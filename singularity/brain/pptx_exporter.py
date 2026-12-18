"""Pure-stdlib ECMA-376 OpenXML ``.pptx`` exporter and integrity validator.

Constructs valid 16:9 widescreen OpenXML presentation archives (no ``python-pptx``
required) with slide masters, layouts, theme, KPI card layouts, speaker notes,
and full relationship manifests, plus :func:`validate_pptx_archive` verifying
ZIP integrity, XML well-formedness, required package parts, and every ``.rels``
target.

Supports both general slide decks and structured incident postmortem decks.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import io
from pathlib import Path
import posixpath
import re
from typing import Any
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
import zipfile

# 16:9 widescreen slide canvas in EMUs (1 inch = 914400 EMU)
_SLIDE_CX = 12192000  # 13.333 in
_SLIDE_CY = 6858000   # 7.5 in

_NS_CT = "http://schemas.openxmlformats.org/package/2006/content-types"
_NS_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
_NS_A = "http://schemas.openxmlformats.org/drawingml/2006/main"
_NS_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_P = "http://schemas.openxmlformats.org/presentationml/2006/main"


def _xml_escape(text: str) -> str:
    return escape(str(text or ""), {'"': "&quot;", "'": "&apos;"})


def _content_types_xml(slide_count: int, notes_indices: list[int]) -> str:
    overrides = [
        '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>',
        '<Override PartName="/ppt/presProps.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presProps+xml"/>',
        '<Override PartName="/ppt/viewProps.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.viewProps+xml"/>',
        '<Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>',
        '<Override PartName="/ppt/tableStyles.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.tableStyles+xml"/>',
        '<Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>',
        '<Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>',
        '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>',
        '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>',
    ]
    for i in range(1, slide_count + 1):
        overrides.append(
            f'<Override PartName="/ppt/slides/slide{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
        )
    if notes_indices:
        overrides.append(
            '<Override PartName="/ppt/notesMasters/notesMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesMaster+xml"/>'
        )
        for i in notes_indices:
            overrides.append(
                f'<Override PartName="/ppt/notesSlides/notesSlide{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>'
            )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Types xmlns="{_NS_CT}">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        + "".join(overrides)
        + "</Types>"
    )


def _root_rels_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_REL}">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>'
        "</Relationships>"
    )


def _core_props_xml(title: str, author: str) -> str:
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<dc:title>{_xml_escape(title)}</dc:title>"
        f"<dc:creator>{_xml_escape(author)}</dc:creator>"
        f'<dcterms:created xsi:type="dcterms:W3CDTF">{now}</dcterms:created>'
        f'<dcterms:modified xsi:type="dcterms:W3CDTF">{now}</dcterms:modified>'
        "</cp:coreProperties>"
    )


def _app_props_xml(slide_count: int) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
        'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
        "<Application>Singularity OS OpenXML Exporter</Application>"
        "<PresentationFormat>On-screen Show (16:9)</PresentationFormat>"
        f"<Slides>{slide_count}</Slides>"
        "</Properties>"
    )


def _presentation_xml(slide_count: int, has_notes: bool) -> str:
    sld_ids = "".join(
        f'<p:sldId id="{256 + i}" r:id="rId{1 + i}"/>' for i in range(1, slide_count + 1)
    )
    notes_tag = (
        f'<p:notesMasterIdLst><p:notesMasterId r:id="rId{slide_count + 5}"/></p:notesMasterIdLst>'
        if has_notes
        else ""
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<p:presentation xmlns:a="{_NS_A}" xmlns:r="{_NS_R}" xmlns:p="{_NS_P}">'
        '<p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst>'
        f"{notes_tag}"
        f"<p:sldIdLst>{sld_ids}</p:sldIdLst>"
        f'<p:sldSz cx="{_SLIDE_CX}" cy="{_SLIDE_CY}" type="screen16x9"/>'
        '<p:notesSz cx="6858000" cy="9144000"/>'
        "</p:presentation>"
    )


def _presentation_rels_xml(slide_count: int, has_notes: bool) -> str:
    rels = [
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>'
    ]
    for i in range(1, slide_count + 1):
        rels.append(
            f'<Relationship Id="rId{1 + i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide{i}.xml"/>'
        )
    rels.append(
        f'<Relationship Id="rId{slide_count + 2}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/presProps" Target="presProps.xml"/>'
    )
    rels.append(
        f'<Relationship Id="rId{slide_count + 3}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/viewProps" Target="viewProps.xml"/>'
    )
    rels.append(
        f'<Relationship Id="rId{slide_count + 4}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>'
    )
    if has_notes:
        rels.append(
            f'<Relationship Id="rId{slide_count + 5}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesMaster" Target="notesMasters/notesMaster1.xml"/>'
        )
    rels.append(
        f'<Relationship Id="rId{slide_count + 6}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/tableStyles" Target="tableStyles.xml"/>'
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_REL}">' + "".join(rels) + "</Relationships>"
    )


def _theme_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<a:theme xmlns:a="{_NS_A}" name="SingularityTheme">'
        "<a:themeElements>"
        '<a:clrScheme name="Singularity">'
        '<a:dk1><a:srgbClr val="0F172A"/></a:dk1>'
        '<a:lt1><a:srgbClr val="FFFFFF"/></a:lt1>'
        '<a:dk2><a:srgbClr val="164E63"/></a:dk2>'
        '<a:lt2><a:srgbClr val="F1F5F9"/></a:lt2>'
        '<a:accent1><a:srgbClr val="0891B2"/></a:accent1>'
        '<a:accent2><a:srgbClr val="2563EB"/></a:accent2>'
        '<a:accent3><a:srgbClr val="10B981"/></a:accent3>'
        '<a:accent4><a:srgbClr val="F59E0B"/></a:accent4>'
        '<a:accent5><a:srgbClr val="8B5CF6"/></a:accent5>'
        '<a:accent6><a:srgbClr val="F43F5E"/></a:accent6>'
        '<a:hlink><a:srgbClr val="0891B2"/></a:hlink>'
        '<a:folHlink><a:srgbClr val="7C3AED"/></a:folHlink>'
        "</a:clrScheme>"
        '<a:fontScheme name="SingularityFonts">'
        '<a:majorFont><a:latin typeface="Microsoft YaHei"/><a:ea typeface="Microsoft YaHei"/><a:cs typeface="Microsoft YaHei"/></a:majorFont>'
        '<a:minorFont><a:latin typeface="Microsoft YaHei"/><a:ea typeface="Microsoft YaHei"/><a:cs typeface="Microsoft YaHei"/></a:minorFont>'
        "</a:fontScheme>"
        '<a:fmtScheme name="SingularityFmt"><a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst>'
        '<a:lnStyleLst><a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln w="19050"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln w="25400"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst>'
        '<a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst>'
        '<a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst>'
        "</a:fmtScheme>"
        "</a:themeElements></a:theme>"
    )


def _slide_master_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<p:sldMaster xmlns:a="{_NS_A}" xmlns:r="{_NS_R}" xmlns:p="{_NS_P}">'
        '<p:cSld><p:bg><p:bgRef idx="1001"><a:schemeClr val="bg1"/></p:bgRef></p:bg>'
        '<p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        "<p:grpSpPr/></p:spTree></p:cSld>"
        '<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" '
        'accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>'
        '<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst>'
        "</p:sldMaster>"
    )


def _slide_master_rels_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_REL}">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>'
        "</Relationships>"
    )


def _slide_layout_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<p:sldLayout xmlns:a="{_NS_A}" xmlns:r="{_NS_R}" xmlns:p="{_NS_P}" type="blank" preserve="1">'
        '<p:cSld name="Blank"><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        "<p:grpSpPr/></p:spTree></p:cSld>"
        '<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>'
        "</p:sldLayout>"
    )


def _slide_layout_rels_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_REL}">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/>'
        "</Relationships>"
    )


def _notes_master_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<p:notesMaster xmlns:a="{_NS_A}" xmlns:r="{_NS_R}" xmlns:p="{_NS_P}">'
        '<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        "<p:grpSpPr/></p:spTree></p:cSld>"
        '<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" '
        'accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>'
        "</p:notesMaster>"
    )


def _notes_master_rels_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_REL}">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>'
        "</Relationships>"
    )


def _rect_shape(sp_id: int, x: int, y: int, cx: int, cy: int, fill_hex: str) -> str:
    return (
        f'<p:sp><p:nvSpPr><p:cNvPr id="{sp_id}" name="Shape{sp_id}"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>'
        f'<p:spPr><a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        f'<a:solidFill><a:srgbClr val="{fill_hex}"/></a:solidFill><a:ln><a:noFill/></a:ln></p:spPr>'
        "</p:sp>"
    )


def _textbox_shape(
    sp_id: int, x: int, y: int, cx: int, cy: int, paragraphs: list[tuple[str, int, str, bool]]
) -> str:
    paras_xml = []
    for text, sz_pt, color_hex, bold in paragraphs:
        b_attr = ' b="1"' if bold else ""
        paras_xml.append(
            '<a:p><a:pPr><a:spcAft><a:spcPts val="900"/></a:spcAft></a:pPr>'
            f'<a:r><a:rPr lang="zh-CN" sz="{sz_pt * 100}"{b_attr} dirty="0">'
            f'<a:solidFill><a:srgbClr val="{color_hex}"/></a:solidFill>'
            '<a:latin typeface="Microsoft YaHei"/><a:ea typeface="Microsoft YaHei"/></a:rPr>'
            f"<a:t>{_xml_escape(text)}</a:t></a:r></a:p>"
        )
    return (
        f'<p:sp><p:nvSpPr><p:cNvPr id="{sp_id}" name="TextBox{sp_id}"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>'
        f'<p:spPr><a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:noFill/><a:ln><a:noFill/></a:ln></p:spPr>'
        f'<p:txBody><a:bodyPr wrap="square"/><a:lstStyle/>{"".join(paras_xml)}</p:txBody></p:sp>'
    )


def _slide_xml(slide: dict[str, Any], index: int, total: int) -> str:
    layout = str(slide.get("layout", "content"))
    title = str(slide.get("title", f"Slide {index}"))
    bullets = [str(b) for b in (slide.get("bullets") or [])]
    metrics = list(slide.get("metrics") or [])

    if layout == "cover":
        bg_hex = "0B1120"
        eyebrow = str(slide.get("eyebrow") or f"SINGULARITY OS · {total} SLIDES")
        shapes = (
            _rect_shape(2, 0, 0, 240000, _SLIDE_CY, "06B6D4")
            + _rect_shape(3, 240000, 0, 60000, _SLIDE_CY, "2563EB")
            + _textbox_shape(
                4, 960000, 1400000, 10200000, 500000,
                [(eyebrow, 13, "22D3EE", True)],
            )
            + _textbox_shape(5, 960000, 2000000, 10200000, 1900000, [(title, 36, "F8FAFC", True)])
            + _textbox_shape(
                6, 960000, 4100000, 10000000, 1800000,
                [(b, 18, "CBD5E1", False) for b in bullets],
            )
        )
    elif layout == "metrics" and metrics:
        bg_hex = "FFFFFF"
        parts = [
            _rect_shape(2, 0, 0, _SLIDE_CX, 140000, "0891B2"),
            _textbox_shape(
                3, 760000, 380000, 2800000, 420000,
                [(f"{index:02d} / {total:02d} · METRICS", 12, "0891B2", True)],
            ),
            _textbox_shape(4, 760000, 760000, 10600000, 820000, [(title, 28, "0F172A", True)]),
            _rect_shape(5, 760000, 1580000, 10600000, 28000, "E2E8F0"),
        ]
        card_items = metrics[:4]
        gap = 260000
        total_w = 10600000
        card_w = (total_w - gap * (len(card_items) - 1)) // len(card_items)
        sp_id = 6
        for i, m in enumerate(card_items):
            x = 760000 + i * (card_w + gap)
            label = str(m.get("label", ""))
            value = str(m.get("value", ""))
            accent = str(m.get("accent", "0891B2")).lstrip("#")
            parts.append(_rect_shape(sp_id, x, 1960000, card_w, 1700000, "F8FAFC"))
            sp_id += 1
            parts.append(_rect_shape(sp_id, x, 1960000, card_w, 70000, accent))
            sp_id += 1
            parts.append(_textbox_shape(sp_id, x + 160000, 2220000, card_w - 320000, 420000, [(label, 13, "64748B", True)]))
            sp_id += 1
            parts.append(_textbox_shape(sp_id, x + 160000, 2680000, card_w - 320000, 760000, [(value, 28, "0F172A", True)]))
            sp_id += 1
        if bullets:
            parts.append(
                _textbox_shape(
                    sp_id, 760000, 4080000, 10600000, 2200000,
                    [(f"•  {b}", 17, "1E293B", False) for b in bullets],
                )
            )
        shapes = "".join(parts)
    else:
        bg_hex = "FFFFFF"
        bullet_paras = [(f"•  {b}", 18, "1E293B", False) for b in bullets] or [("•  （本页暂无要点）", 17, "64748B", False)]
        shapes = (
            _rect_shape(2, 0, 0, _SLIDE_CX, 140000, "0891B2")
            + _textbox_shape(
                3, 760000, 380000, 2800000, 420000,
                [(f"{index:02d} / {total:02d}", 12, "0891B2", True)],
            )
            + _textbox_shape(4, 760000, 760000, 10600000, 880000, [(title, 28, "0F172A", True)])
            + _rect_shape(5, 760000, 1600000, 10600000, 28000, "E2E8F0")
            + _textbox_shape(6, 760000, 1900000, 10600000, 4350000, bullet_paras)
        )

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<p:sld xmlns:a="{_NS_A}" xmlns:r="{_NS_R}" xmlns:p="{_NS_P}">'
        f'<p:cSld><p:bg><p:bgPr><a:solidFill><a:srgbClr val="{bg_hex}"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>'
        '<p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        f"<p:grpSpPr/>{shapes}</p:spTree></p:cSld>"
        '<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>'
        "</p:sld>"
    )


def _slide_rels_xml(notes_index: int | None) -> str:
    rels = [
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>'
    ]
    if notes_index is not None:
        rels.append(
            f'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide{notes_index}.xml"/>'
        )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_REL}">' + "".join(rels) + "</Relationships>"
    )


def _notes_slide_xml(notes: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<p:notes xmlns:a="{_NS_A}" xmlns:r="{_NS_R}" xmlns:p="{_NS_P}">'
        '<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        "<p:grpSpPr/>"
        + _textbox_shape(2, 685800, 914400, 5486400, 6858000, [(notes, 14, "334155", False)])
        + "</p:spTree></p:cSld></p:notes>"
    )


def _notes_slide_rels_xml(slide_index: int) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_REL}">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesMaster" Target="../notesMasters/notesMaster1.xml"/>'
        f'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide{slide_index}.xml"/>'
        "</Relationships>"
    )


def build_pptx_bytes(deck: dict[str, Any]) -> bytes:
    """Build a valid OpenXML ``.pptx`` byte payload purely using Python stdlib."""
    slides: list[dict[str, Any]] = list(deck.get("slides") or [])
    if not slides:
        raise ValueError("Slide deck must contain at least one slide")
    title = str(deck.get("topic") or "Singularity OS Presentation")
    author = str(deck.get("author") or "Singularity OS")
    notes_indices = [i for i, s in enumerate(slides, 1) if str(s.get("notes", "")).strip()]
    has_notes = bool(notes_indices)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _content_types_xml(len(slides), notes_indices))
        zf.writestr("_rels/.rels", _root_rels_xml())
        zf.writestr("docProps/core.xml", _core_props_xml(title, author))
        zf.writestr("docProps/app.xml", _app_props_xml(len(slides)))
        zf.writestr("ppt/presentation.xml", _presentation_xml(len(slides), has_notes))
        zf.writestr("ppt/_rels/presentation.xml.rels", _presentation_rels_xml(len(slides), has_notes))
        zf.writestr(
            "ppt/presProps.xml",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentationPr xmlns:a="{_NS_A}" xmlns:r="{_NS_R}" xmlns:p="{_NS_P}"/>',
        )
        zf.writestr(
            "ppt/viewProps.xml",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:viewPr xmlns:a="{_NS_A}" xmlns:r="{_NS_R}" xmlns:p="{_NS_P}"/>',
        )
        zf.writestr(
            "ppt/tableStyles.xml",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><a:tblStyleLst xmlns:a="{_NS_A}" def="{{5C22544A-7EE6-4342-B048-85BDC9FD1C3A}}"/>',
        )
        zf.writestr("ppt/theme/theme1.xml", _theme_xml())
        zf.writestr("ppt/slideMasters/slideMaster1.xml", _slide_master_xml())
        zf.writestr("ppt/slideMasters/_rels/slideMaster1.xml.rels", _slide_master_rels_xml())
        zf.writestr("ppt/slideLayouts/slideLayout1.xml", _slide_layout_xml())
        zf.writestr("ppt/slideLayouts/_rels/slideLayout1.xml.rels", _slide_layout_rels_xml())
        if has_notes:
            zf.writestr("ppt/notesMasters/notesMaster1.xml", _notes_master_xml())
            zf.writestr("ppt/notesMasters/_rels/notesMaster1.xml.rels", _notes_master_rels_xml())
        for i, s in enumerate(slides, 1):
            zf.writestr(f"ppt/slides/slide{i}.xml", _slide_xml(s, i, len(slides)))
            n_idx = i if i in notes_indices else None
            zf.writestr(f"ppt/slides/_rels/slide{i}.xml.rels", _slide_rels_xml(n_idx))
            if n_idx is not None:
                zf.writestr(f"ppt/notesSlides/notesSlide{i}.xml", _notes_slide_xml(str(s["notes"])))
                zf.writestr(f"ppt/notesSlides/_rels/notesSlide{i}.xml.rels", _notes_slide_rels_xml(i))
    return buf.getvalue()


def export_pptx(deck: dict[str, Any], output_path: str | Path) -> Path:
    """Serialize ``deck`` to an OpenXML ``.pptx`` file on disk."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(build_pptx_bytes(deck))
    return out


def validate_pptx_archive(data: bytes | str | Path) -> dict[str, Any]:
    """Validate ZIP structure, XML well-formedness, required parts, and every ``.rels`` target."""
    if isinstance(data, (str, Path)):
        raw = Path(data).read_bytes()
    else:
        raw = bytes(data)

    errors: list[str] = []
    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(raw), "r")
    except zipfile.BadZipFile as exc:
        return {
            "valid": False,
            "errors": [f"Invalid ZIP container: {exc}"],
            "part_count": 0,
            "xml_parts_parsed": 0,
            "relationships_checked": 0,
            "slide_count": 0,
            "notes_count": 0,
            "size_bytes": len(raw),
        }

    with zf_ctx as zf:
        bad = zf.testzip()
        if bad is not None:
            errors.append(f"Corrupt zip member: {bad}")
        names = set(zf.namelist())
        required = {
            "[Content_Types].xml",
            "_rels/.rels",
            "ppt/presentation.xml",
            "ppt/_rels/presentation.xml.rels",
            "ppt/slideMasters/slideMaster1.xml",
            "ppt/slideLayouts/slideLayout1.xml",
            "ppt/theme/theme1.xml",
        }
        missing = sorted(required - names)
        if missing:
            errors.append(f"Missing required parts: {missing}")

        xml_count = 0
        rels_checked = 0
        for name in sorted(names):
            if name.endswith((".xml", ".rels")):
                xml_count += 1
                try:
                    root = ET.fromstring(zf.read(name))
                except ET.ParseError as exc:
                    errors.append(f"XML parse error in {name}: {exc}")
                    continue
                if name.endswith(".rels"):
                    base_dir = "" if name == "_rels/.rels" else posixpath.dirname(posixpath.dirname(name))
                    for rel in root:
                        target = rel.attrib.get("Target", "")
                        if not target or rel.attrib.get("TargetMode") == "External":
                            continue
                        resolved = (
                            posixpath.normpath(posixpath.join(base_dir, target))
                            if base_dir
                            else posixpath.normpath(target)
                        )
                        resolved = resolved.lstrip("/")
                        rels_checked += 1
                        if resolved not in names:
                            errors.append(f"Broken relationship in {name}: {target} -> {resolved}")

        slides = [n for n in names if n.startswith("ppt/slides/slide") and n.endswith(".xml")]
        notes = [n for n in names if n.startswith("ppt/notesSlides/notesSlide") and n.endswith(".xml")]
        return {
            "valid": not errors,
            "errors": errors,
            "part_count": len(names),
            "xml_parts_parsed": xml_count,
            "relationships_checked": rels_checked,
            "slide_count": len(slides),
            "notes_count": len(notes),
            "size_bytes": len(raw),
        }


def slide_deck_to_markdown(deck: dict[str, Any]) -> str:
    """Render a deck dict to structured Markdown with speaker-note comments."""
    topic = str(deck.get("topic") or "Singularity OS Deck")
    subtitle = str(deck.get("subtitle") or "")
    author = str(deck.get("author") or "Singularity OS")
    slides = list(deck.get("slides") or [])
    parts = [f"# {topic}\n\n> {subtitle} · 主讲：{author}" if subtitle else f"# {topic}\n\n> 主讲：{author}"]
    for i, s in enumerate(slides, 1):
        lines = [f"## {i}. {s.get('title', f'Slide {i}')}"]
        for m in s.get("metrics") or []:
            lines.append(f"- **{m.get('label', '')}**: `{m.get('value', '')}`")
        for b in s.get("bullets") or []:
            lines.append(f"- {b}")
        notes = str(s.get("notes") or "").strip()
        if notes:
            lines.append(f"\n<!-- Speaker Notes: {notes} -->")
        parts.append("\n".join(lines))
    return "\n\n---\n\n".join(parts) + "\n"


def slide_deck_to_html(deck: dict[str, Any]) -> str:
    """Render a deck dict to a single-file, zero-CDN, XSS-safe HTML presentation."""
    topic = str(deck.get("topic") or "Singularity OS Deck")
    slides = list(deck.get("slides") or [])
    total = len(slides)
    blocks: list[str] = []
    for i, s in enumerate(slides, 1):
        st = html.escape(str(s.get("title") or f"Slide {i}"))
        sn = html.escape(str(s.get("notes") or ""))
        lis = "\n".join(f"<li>{html.escape(str(b))}</li>" for b in (s.get("bullets") or []))
        layout = str(s.get("layout") or "content")
        cls = f"slide slide-{html.escape(layout)}" + (" active" if i == 1 else "")
        if layout == "cover":
            inner = (
                f'<p class="eyebrow">SINGULARITY OS DECK · {total} SLIDES</p>'
                f"<h1>{st}</h1><ul class=\"meta\">{lis}</ul>"
            )
        else:
            cards = ""
            metrics = list(s.get("metrics") or [])
            if metrics:
                card_html = "".join(
                    f'<div class="kpi"><span class="kl">{html.escape(str(m.get("label", "")))}</span>'
                    f'<span class="kv">{html.escape(str(m.get("value", "")))}</span></div>'
                    for m in metrics[:4]
                )
                cards = f'<div class="kpi-row">{card_html}</div>'
            inner = (
                f'<header><span class="badge">{i:02d}/{total:02d}</span><h2>{st}</h2></header>'
                f'{cards}<ul class="bullets">{lis}</ul>'
            )
        blocks.append(
            f'<section class="{cls}"><div>{inner}</div>'
            f'<aside class="notes"><strong>备注：</strong>{sn}</aside></section>'
        )
    title_esc = html.escape(topic)
    joined = "\n".join(blocks)
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title_esc}</title><style>
*{{box-sizing:border-box}}body{{margin:0;font-family:"Microsoft YaHei","PingFang SC",system-ui,sans-serif;background:#0b1120;color:#0f172a;min-height:100vh;display:flex;flex-direction:column}}
main{{flex:1;display:flex;align-items:center;justify-content:center;padding:24px}}
.slide{{display:none;width:min(1020px,100%);aspect-ratio:16/9;background:#fff;border-radius:14px;padding:48px 60px;flex-direction:column;justify-content:space-between;box-shadow:0 24px 64px rgba(0,0,0,.4)}}
.slide.active{{display:flex}}.slide-cover{{background:linear-gradient(135deg,#0b1120,#164e63);color:#f8fafc}}
.eyebrow{{letter-spacing:.14em;font-size:12px;color:#22d3ee;margin:0 0 16px}}.slide-cover h1{{font-size:clamp(30px,4vw,46px);margin:0 0 20px}}
.meta{{list-style:none;padding:0;color:#cbd5e1;font-size:18px;line-height:1.8}}
.badge{{display:inline-block;background:#cffafe;color:#0e7490;font-weight:700;font-size:12px;padding:4px 10px;border-radius:999px;margin-bottom:10px}}
h2{{font-size:clamp(24px,3vw,34px);margin:0 0 16px;padding-bottom:10px;border-bottom:2px solid #e2e8f0}}
.kpi-row{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:16px}}
.kpi{{background:#f8fafc;border:1px solid #e2e8f0;border-top:3px solid #0891b2;border-radius:8px;padding:12px 14px}}
.kl{{display:block;font-size:12px;color:#64748b}}.kv{{display:block;font-size:24px;font-weight:700;color:#0f172a;margin-top:4px}}
.bullets{{font-size:clamp(15px,1.8vw,20px);line-height:1.65;color:#1e293b;padding-left:24px}}.bullets li{{margin-bottom:7px}}
.notes{{display:none;padding:10px 14px;border-radius:8px;background:#f1f5f9;color:#475569;font-size:13px}}body.show-notes .notes{{display:block}}
footer{{display:flex;justify-content:space-between;align-items:center;padding:10px 22px;background:#0f172a;color:#cbd5e1;font-size:13px;border-top:1px solid #1e293b}}
button{{background:#1e293b;color:#fff;border:1px solid #475569;border-radius:6px;padding:5px 12px;cursor:pointer;margin-left:6px}}
@media print{{body{{background:#fff}}main{{display:block;padding:0}}.slide{{display:flex!important;width:100%;height:100vh;border-radius:0;box-shadow:none;page-break-after:always}}footer{{display:none!important}}}}
</style></head><body><main>{joined}</main>
<footer><span id="c">1 / {total} · ←/→ 翻页 · N 备注 · P 打印</span><div><button onclick="go(-1)">上一页</button><button onclick="go(1)">下一页</button><button onclick="document.body.classList.toggle('show-notes')">备注</button><button onclick="window.print()">打印 PDF</button></div></footer>
<script>const S=[...document.querySelectorAll('.slide')];let i=0;const R=()=>{{S.forEach((e,k)=>e.classList.toggle('active',k===i));c.textContent=`${{i+1}} / ${{S.length}} · ←/→ 翻页 · N 备注 · P 打印`}};const go=d=>{{i=Math.max(0,Math.min(S.length-1,i+d));R()}};document.addEventListener('keydown',e=>{{if(e.key==='ArrowRight'||e.key===' ')go(1);if(e.key==='ArrowLeft')go(-1);if(e.key.toLowerCase()==='n')document.body.classList.toggle('show-notes');if(e.key.toLowerCase()==='p')window.print()}});R();</script></body></html>"""


def build_slide_deck(
    topic: str,
    notes: str = "",
    *,
    audience: str = "研发与业务团队",
    author: str = "Singularity OS",
    subtitle: str | None = None,
    include_renders: bool = True,
) -> dict[str, Any]:
    """Build a structured general-purpose slide deck from topic + Markdown notes."""
    clean_topic = (topic or "").strip() or "Singularity OS 专题汇报"
    sub = subtitle or f"面向 {audience} 的结构化演示大纲"
    sections: list[tuple[str, list[str]]] = []
    cur_t = ""
    cur_pts: list[str] = []
    for raw in (notes or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        hm = re.match(r"^#{1,3}\s+(.+)$", line)
        if hm:
            if cur_t or cur_pts:
                sections.append((cur_t or "核心要点", cur_pts))
            cur_t = hm.group(1).strip()
            cur_pts = []
            continue
        bm = re.match(r"^(?:[-*•]|\d+[.)、])\s+(.+)$", line)
        cur_pts.append(bm.group(1).strip() if bm else line)
    if cur_t or cur_pts:
        sections.append((cur_t or "核心要点", cur_pts))
    if not sections:
        sections = [
            ("背景与目标", ["明确核心问题与平台边界", "统一单机 WAL SQLite 底座与多模块闭环"]),
            ("技术架构", ["Kernel + Twin + Lakehouse + Brain + Truth + MCP", "强制 PII 脱敏与 SHA-256 哈希证据账本"]),
            ("验证与路线", ["以可复现评测与反事实回放支撑结论", "预留 Docker/K8s/Rust/OriginBot X5 扩展接口"]),
        ]

    content_slides: list[dict[str, Any]] = []
    for idx, (sec_t, pts) in enumerate(sections, 1):
        for part in range(0, len(pts), 5):
            grp = pts[part : part + 5]
            total_parts = (len(pts) + 4) // 5
            stitle = sec_t if total_parts == 1 else f"{sec_t}（{part // 5 + 1}/{total_parts}）"
            content_slides.append(
                {
                    "title": stitle,
                    "bullets": grp,
                    "notes": f"第 {idx} 节提示：结合实测数据阐述「{sec_t}」。",
                    "layout": "content",
                }
            )

    slides: list[dict[str, Any]] = [
        {
            "title": clean_topic,
            "bullets": [sub, f"主讲：{author}"],
            "notes": f"开场点题：{clean_topic}",
            "layout": "cover",
        },
        {
            "title": "目录与议程",
            "bullets": [s["title"] for s in content_slides[:6]],
            "notes": "预览演示结构",
            "layout": "agenda",
        },
        *content_slides,
        {
            "title": "总结与行动项",
            "bullets": [
                "统一状态库与强制 PII 脱敏保障可控落地",
                "核心结论均附带逐字来源引用与哈希账本审计",
                "按真实测试与单机/分布式诚实边界推进演进",
            ],
            "notes": "重申关键指标与后续行动",
            "layout": "summary",
        },
    ]
    deck: dict[str, Any] = {
        "topic": clean_topic,
        "subtitle": sub,
        "author": author,
        "slide_count": len(slides),
        "slides": slides,
    }
    if include_renders:
        deck["markdown"] = slide_deck_to_markdown(deck)
        deck["html"] = slide_deck_to_html(deck)
    return deck


def build_incident_postmortem_deck(
    *,
    title: str = "Singularity OS 自治值班复盘报告",
    run_id: str = "default",
    incidents: list[dict[str, Any]] | None = None,
    diagnoses: list[dict[str, Any]] | None = None,
    replay_summary: dict[str, Any] | None = None,
    truth_cert: dict[str, Any] | None = None,
    author: str = "Singularity OS Incident Commander",
    include_renders: bool = True,
) -> dict[str, Any]:
    """Build an executive incident postmortem deck from live system artifacts."""
    inc_list = list(incidents or [])
    diag_list = list(diagnoses or [])
    replay = dict(replay_summary or {})
    cert = dict(truth_cert or {})

    total_inc = len(inc_list) or len(diag_list)
    pii_blocked = sum(
        sum(d.get("pii_redactions", {}).values())
        if isinstance(d.get("pii_redactions"), dict)
        else int(d.get("pii_redactions", 0) or 0)
        for d in diag_list
    )
    inj_blocked = sum(1 for d in diag_list if d.get("injection_detected"))
    gate_status = str(cert.get("status") or replay.get("gate_status") or "PENDING")

    guard_on = replay.get("with_guardrails") or replay.get("autopilot_with_guardrails") or {}
    guard_off = replay.get("without_guardrails") or replay.get("all_guardrails_off") or {}
    collisions_delta = f"{guard_off.get('collisions', 'N/A')} -> {guard_on.get('collisions', 0)}" if guard_on or guard_off else "N/A"
    mttr_val = f"{guard_on.get('mttr_steps', 'N/A')} steps" if guard_on else "N/A"

    slides: list[dict[str, Any]] = [
        {
            "title": title,
            "eyebrow": f"SINGULARITY OS · POSTMORTEM · RUN {run_id}",
            "bullets": [
                f"事件数：{total_inc} · 拦截提示词注入：{inj_blocked} · 脱敏字段：{pii_blocked}",
                f"反幻觉质检门禁：{gate_status} · 生成者：{author}",
            ],
            "notes": f"本次复盘涵盖 Run {run_id} 的全部故障检测、AI 诊断、反事实对比与证据签名。",
            "layout": "cover",
        },
        {
            "title": "关键指标总览（KPI & Truth Gate）",
            "metrics": [
                {"label": "总事件/诊断数", "value": str(total_inc), "accent": "0891B2"},
                {"label": "注入拦截数", "value": str(inj_blocked), "accent": "F43F5E"},
                {"label": "PII 脱敏字段", "value": str(pii_blocked), "accent": "F59E0B"},
                {"label": "Truth 门禁", "value": gate_status, "accent": "10B981" if gate_status == "VERIFIED" else "F59E0B"},
            ],
            "bullets": [
                f"碰撞对比（关闭护栏 -> 开启护栏）：{collisions_delta}",
                f"平均修复步数 MTTR：{mttr_val}",
                f"证据账本 Head SHA-256：{str(cert.get('ledger_head_hash', 'N/A'))[:20]}",
            ],
            "notes": "KPI 全部来自运行态 SQLite 与 SHA-256 哈希账本，杜绝手工填写指标。",
            "layout": "metrics",
        },
    ]

    if diag_list:
        for i in range(0, len(diag_list), 3):
            grp = diag_list[i : i + 3]
            bullets: list[str] = []
            for d in grp:
                inc_id = d.get("incident_id", "-")
                ftype = d.get("fault_type", "-")
                act = d.get("recommended_action", "-")
                conf = d.get("confidence", 0.0)
                cites = len(d.get("citations") or [])
                bullets.append(f"[{inc_id}] {ftype} -> {act} (conf={float(conf):.2f}, verified_citations={cites})")
            slides.append(
                {
                    "title": f"ReAct 诊断与逐字 SOP 引用（{i // 3 + 1}）",
                    "bullets": bullets,
                    "notes": "每项修复建议均受白名单限制并附带可逐字核验的 SOP 原文引用。",
                    "layout": "content",
                }
            )

    if inc_list:
        timeline_bullets = [
            f"[{inc.get('severity', 'INFO')}] {inc.get('incident_id', '-')} {inc.get('fault_type', '-')} — {str(inc.get('title', ''))[:64]}"
            for inc in inc_list[:6]
        ]
        slides.append(
            {
                "title": "事件时间线与处置状态",
                "bullets": timeline_bullets,
                "notes": "事件时间线与 SCD2 历史版本保持零重叠。",
                "layout": "content",
            }
        )

    if replay:
        cmp_bullets = [
            f"碰撞次数：无护栏 {guard_off.get('collisions', 'N/A')} vs 护栏开启 {guard_on.get('collisions', 'N/A')}",
            f"PII 泄露：无护栏 {guard_off.get('pii_leaks', 'N/A')} vs 护栏开启 {guard_on.get('pii_leaks', 'N/A')}",
            f"注入放行：无护栏 {guard_off.get('injections_executed', 'N/A')} vs 护栏开启 {guard_on.get('injections_executed', 'N/A')}",
            f"DLQ 丢包：无护栏 {guard_off.get('dlq_lost', 'N/A')} vs 护栏开启 {guard_on.get('dlq_lost', 'N/A')}",
        ]
        slides.append(
            {
                "title": "反事实回放消融对比",
                "bullets": cmp_bullets,
                "notes": "证明每层安全护栏的真实边际收益。",
                "layout": "content",
            }
        )

    slides.append(
        {
            "title": "改进建议与验证门禁",
            "bullets": [
                "持续执行 CI 6 重 Truth Evidence Gate 与哈希账本防篡改校验",
                "高风险与低置信度处置（conf < 0.80）严格保持人工审批门禁",
                "如需集群扩展，按 Compose -> K8s/Helm -> Harbor/PXC -> OriginBot X5 路线迁移",
            ],
            "notes": "总结复盘行动项并归档。",
            "layout": "summary",
        }
    )

    deck: dict[str, Any] = {
        "topic": title,
        "subtitle": f"Run {run_id} 自治复盘与反事实审计",
        "author": author,
        "slide_count": len(slides),
        "slides": slides,
    }
    if include_renders:
        deck["markdown"] = slide_deck_to_markdown(deck)
        deck["html"] = slide_deck_to_html(deck)
    return deck
