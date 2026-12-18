"""Multi-way recall (TF-IDF cosine + tag Jaccard + train-only LOO popularity) & L2 LR ranker.

Uses NumPy when installed and falls back transparently to pure Python `math` so CI and
zero-dependency environments run identically. Persists catalog (`rec_items`) and user-level
70/30 split interactions (`rec_interactions`) in `SingularityDB`. Popularity features use
training users strictly, with leave-one-user-out (LOO) self-label subtraction on training
rows to eliminate target leakage. Reports `AUC`, `Precision@K`, `Recall@K`, `NDCG@K`,
`catalog_coverage`, and `gini_index`.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import json
import math
import random
import re
import threading
import time
from typing import Any, Sequence

try:
    import numpy as np  # type: ignore[import-not-found]

    HAS_NUMPY = True
except ImportError:  # pragma: no cover - exercised explicitly via use_numpy=False
    np = None  # type: ignore[assignment]
    HAS_NUMPY = False

from singularity.kernel.db import SingularityDB

TOKEN_PATTERN = re.compile(r"[a-z0-9_+#.-]+|[\u4e00-\u9fff]+")
CITIES = ("北京", "上海", "深圳", "杭州", "武汉", "成都")
SENIORITY_LEVELS = ("junior", "mid", "senior")
FEATURE_NAMES = (
    "tfidf_cosine",
    "tag_jaccard",
    "city_match",
    "seniority_fit",
    "popularity",
    "domain_hit",
)

DOMAIN_SPECS: dict[str, dict[str, list[str]]] = {
    "data_eng": {
        "titles": ["数据仓库工程师", "实时数仓开发", "大数据平台工程师", "ETL开发工程师"],
        "skills": ["hive", "spark", "flink", "kafka", "clickhouse", "sql", "etl", "scd2", "datax", "数仓", "拉链表"],
    },
    "backend": {
        "titles": ["后端开发工程师", "微服务开发", "Java/Go平台开发", "API架构工程师"],
        "skills": ["java", "spring", "go", "redis", "mysql", "grpc", "rocketmq", "docker", "微服务", "并发"],
    },
    "ai_llm": {
        "titles": ["LLM应用工程师", "RAG智能体开发", "机器学习工程师", "NLP算法工程师"],
        "skills": ["python", "pytorch", "rag", "llm", "agent", "tfidf", "embedding", "qlora", "微调", "推荐"],
    },
    "frontend": {
        "titles": ["前端开发工程师", "React全栈开发", "多端应用开发", "可视化前端"],
        "skills": ["react", "typescript", "vue", "vite", "flutter", "zustand", "echarts", "css", "前端", "多端"],
    },
    "devops": {
        "titles": ["云原生运维工程师", "SRE稳定性工程师", "DevOps平台开发", "容器平台工程师"],
        "skills": ["kubernetes", "helm", "jenkins", "harbor", "linux", "prometheus", "terraform", "nginx", "容器", "运维"],
    },
    "robotics": {
        "titles": ["ROS2机器人工程师", "导航规划开发", "嵌入式视觉开发", "自主巡检系统"],
        "skills": ["ros2", "nav2", "slam", "tf2", "gazebo", "opencv", "cpp", "urdf", "机器人", "激光雷达"],
    },
}


@dataclass(frozen=True)
class CatalogItem:
    item_id: str
    title: str
    domain: str
    city: str
    seniority: str
    tags: tuple[str, ...]
    text: str


JobItem = CatalogItem


@dataclass(frozen=True)
class UserProfile:
    user_id: str
    preferred_domains: tuple[str, ...]
    city: str
    seniority: str
    skills: tuple[str, ...]
    query_text: str
    split: str = "train"


@dataclass(frozen=True)
class Interaction:
    user_id: str
    item_id: str
    label: int


def tokenize_text(text: str) -> list[str]:
    """Tokenize English/technical terms and Chinese character bigrams."""
    tokens: list[str] = []
    for match in TOKEN_PATTERN.findall(text.lower()):
        if re.fullmatch(r"[\u4e00-\u9fff]+", match):
            if len(match) <= 2:
                tokens.append(match)
            else:
                tokens.extend(match[i : i + 2] for i in range(len(match) - 1))
        else:
            tokens.append(match)
    return tokens


def _resolve_use_numpy(use_numpy: bool | None) -> bool:
    if use_numpy is None:
        return HAS_NUMPY
    if use_numpy and not HAS_NUMPY:
        return False
    return bool(use_numpy)


def _sigmoid_scalar(z: float) -> float:
    zc = max(-35.0, min(35.0, float(z)))
    return 1.0 / (1.0 + math.exp(-zc))


class TfidfVectorizerLite:
    """Smooth-IDF, L2-normalized TF-IDF vectorizer (NumPy or pure-Python backend)."""

    def __init__(self, *, use_numpy: bool | None = None) -> None:
        self.use_numpy = _resolve_use_numpy(use_numpy)
        self.vocab_: dict[str, int] = {}
        self.idf_: Any = []

    def fit(self, corpus: Sequence[str]) -> "TfidfVectorizerLite":
        n_docs = len(corpus)
        if n_docs == 0:
            raise ValueError("Cannot fit TF-IDF vectorizer on an empty corpus")
        df: Counter[str] = Counter()
        for doc in corpus:
            for term in set(tokenize_text(doc)):
                df[term] += 1
        sorted_terms = sorted(df.keys())
        self.vocab_ = {term: idx for idx, term in enumerate(sorted_terms)}
        idf_vals = [math.log((1.0 + n_docs) / (1.0 + df[term])) + 1.0 for term in sorted_terms]
        self.idf_ = np.array(idf_vals, dtype=np.float64) if self.use_numpy else idf_vals
        return self

    def transform(self, documents: Sequence[str]) -> Any:
        if not self.vocab_:
            raise ValueError("Vectorizer must be fitted before transform")
        n_vocab = len(self.vocab_)
        if self.use_numpy:
            mat = np.zeros((len(documents), n_vocab), dtype=np.float64)
            for row_idx, doc in enumerate(documents):
                counts = Counter(tokenize_text(doc))
                for term, cnt in counts.items():
                    col_idx = self.vocab_.get(term)
                    if col_idx is not None:
                        mat[row_idx, col_idx] = (1.0 + math.log(cnt)) * self.idf_[col_idx]
                norm = float(np.linalg.norm(mat[row_idx]))
                if norm > 0.0:
                    mat[row_idx] /= norm
            return mat

        rows: list[list[float]] = []
        for doc in documents:
            vec = [0.0] * n_vocab
            counts = Counter(tokenize_text(doc))
            sq_sum = 0.0
            for term, cnt in counts.items():
                col_idx = self.vocab_.get(term)
                if col_idx is not None:
                    val = (1.0 + math.log(cnt)) * self.idf_[col_idx]
                    vec[col_idx] = val
                    sq_sum += val * val
            norm = math.sqrt(sq_sum)
            if norm > 0.0:
                inv = 1.0 / norm
                vec = [v * inv for v in vec]
            rows.append(vec)
        return rows

    def fit_transform(self, corpus: Sequence[str]) -> Any:
        return self.fit(corpus).transform(corpus)


def cosine_similarity_matrix(a: Any, b: Any, *, use_numpy: bool | None = None) -> list[list[float]]:
    """Compute pairwise cosine similarity between row matrices `a` and `b`."""
    if _resolve_use_numpy(use_numpy) and HAS_NUMPY and isinstance(a, np.ndarray) and isinstance(b, np.ndarray):
        a_norm = np.linalg.norm(a, axis=1, keepdims=True)
        b_norm = np.linalg.norm(b, axis=1, keepdims=True)
        a_safe = np.divide(a, a_norm, out=np.zeros_like(a, dtype=np.float64), where=a_norm > 0.0)
        b_safe = np.divide(b, b_norm, out=np.zeros_like(b, dtype=np.float64), where=b_norm > 0.0)
        return (a_safe @ b_safe.T).tolist()

    a_rows = a.tolist() if HAS_NUMPY and isinstance(a, np.ndarray) else [list(r) for r in a]
    b_rows = b.tolist() if HAS_NUMPY and isinstance(b, np.ndarray) else [list(r) for r in b]
    b_norms = [math.sqrt(sum(v * v for v in row)) for row in b_rows]
    out: list[list[float]] = []
    for row_a in a_rows:
        norm_a = math.sqrt(sum(v * v for v in row_a))
        if norm_a == 0.0:
            out.append([0.0] * len(b_rows))
            continue
        sims: list[float] = []
        for row_b, norm_b in zip(b_rows, b_norms):
            if norm_b == 0.0:
                sims.append(0.0)
            else:
                dot = sum(x * y for x, y in zip(row_a, row_b))
                sims.append(dot / (norm_a * norm_b))
        out.append(sims)
    return out


class LogisticRegressionL2:
    """Binary L2-regularized Logistic Regression (NumPy or pure-Python gradient descent)."""

    def __init__(
        self,
        learning_rate: float = 0.25,
        l2_reg: float = 0.5,
        epochs: int = 350,
        *,
        use_numpy: bool | None = None,
    ) -> None:
        self.learning_rate = float(learning_rate)
        self.l2_reg = float(l2_reg)
        self.epochs = int(epochs)
        self.use_numpy = _resolve_use_numpy(use_numpy)
        self.weights_: list[float] = []
        self.bias_: float = 0.0
        self.feature_mean_: list[float] = []
        self.feature_std_: list[float] = []
        self.loss_history: list[float] = []

    def fit(self, x: Sequence[Sequence[float]], y: Sequence[int | float]) -> "LogisticRegressionL2":
        n_samples = len(x)
        if n_samples == 0 or n_samples != len(y):
            raise ValueError("Invalid feature matrix or label vector shape")

        if self.use_numpy:
            x_arr = np.asarray(x, dtype=np.float64)
            y_arr = np.asarray(y, dtype=np.float64)
            mean = np.mean(x_arr, axis=0)
            std = np.std(x_arr, axis=0)
            safe_std = np.where(std > 1e-8, std, 1.0)
            x_std = (x_arr - mean) / safe_std
            n_s, n_f = x_std.shape
            w = np.zeros(n_f, dtype=np.float64)
            b = 0.0
            eps = 1e-12
            history: list[float] = []
            for _ in range(self.epochs):
                z = np.clip(x_std @ w + b, -35.0, 35.0)
                probs = 1.0 / (1.0 + np.exp(-z))
                p_safe = np.clip(probs, eps, 1.0 - eps)
                bce = -float(np.mean(y_arr * np.log(p_safe) + (1.0 - y_arr) * np.log(1.0 - p_safe)))
                reg = 0.5 * (self.l2_reg / n_s) * float(np.dot(w, w))
                history.append(bce + reg)
                err = probs - y_arr
                grad_w = (x_std.T @ err) / n_s + (self.l2_reg / n_s) * w
                grad_b = float(np.mean(err))
                w -= self.learning_rate * grad_w
                b -= self.learning_rate * grad_b
            self.feature_mean_ = mean.tolist()
            self.feature_std_ = safe_std.tolist()
            self.weights_ = w.tolist()
            self.bias_ = float(b)
            self.loss_history = history
            return self

        # Pure-Python fallback (zero external dependencies)
        n_f = len(x[0])
        means = [sum(float(row[j]) for row in x) / n_samples for j in range(n_f)]
        stds: list[float] = []
        for j in range(n_f):
            var = sum((float(row[j]) - means[j]) ** 2 for row in x) / n_samples
            s = math.sqrt(var)
            stds.append(s if s > 1e-8 else 1.0)
        x_std_py = [
            [(float(row[j]) - means[j]) / stds[j] for j in range(n_f)] for row in x
        ]
        y_py = [float(v) for v in y]
        w_py = [0.0] * n_f
        b_py = 0.0
        eps = 1e-12
        inv_n = 1.0 / n_samples
        reg_scale = self.l2_reg * inv_n
        history_py: list[float] = []
        for _ in range(self.epochs):
            bce_sum = 0.0
            grad_w = [0.0] * n_f
            grad_b = 0.0
            for row, target in zip(x_std_py, y_py):
                z = b_py
                for j in range(n_f):
                    z += row[j] * w_py[j]
                p = _sigmoid_scalar(z)
                p_safe = max(eps, min(1.0 - eps, p))
                bce_sum -= target * math.log(p_safe) + (1.0 - target) * math.log(1.0 - p_safe)
                err = p - target
                grad_b += err
                for j in range(n_f):
                    grad_w[j] += row[j] * err
            reg_term = 0.5 * reg_scale * sum(wj * wj for wj in w_py)
            history_py.append(bce_sum * inv_n + reg_term)
            for j in range(n_f):
                w_py[j] -= self.learning_rate * (grad_w[j] * inv_n + reg_scale * w_py[j])
            b_py -= self.learning_rate * (grad_b * inv_n)

        self.feature_mean_ = means
        self.feature_std_ = stds
        self.weights_ = w_py
        self.bias_ = b_py
        self.loss_history = history_py
        return self

    def predict_proba(self, x: Sequence[Sequence[float]]) -> list[float]:
        if not x:
            return []
        if self.use_numpy:
            x_arr = np.asarray(x, dtype=np.float64)
            mean = np.asarray(self.feature_mean_, dtype=np.float64)
            std = np.asarray(self.feature_std_, dtype=np.float64)
            w = np.asarray(self.weights_, dtype=np.float64)
            z = np.clip(((x_arr - mean) / std) @ w + self.bias_, -35.0, 35.0)
            return (1.0 / (1.0 + np.exp(-z))).tolist()

        n_f = len(self.weights_)
        probs: list[float] = []
        for row in x:
            z = self.bias_
            for j in range(n_f):
                z += ((float(row[j]) - self.feature_mean_[j]) / self.feature_std_[j]) * self.weights_[j]
            probs.append(_sigmoid_scalar(z))
        return probs


def compute_roc_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    """Exact tie-aware ROC-AUC via Mann-Whitney U rank sum."""
    n = len(y_true)
    if n != len(y_score) or n == 0:
        raise ValueError("y_true and y_score must be non-empty and equal length")
    n_pos = sum(1 for y in y_true if int(y) == 1)
    n_neg = n - n_pos
    if n_pos == 0 or n_neg == 0:
        raise ValueError("ROC-AUC requires both positive and negative labels")
    pairs = sorted(((float(s), int(y)) for s, y in zip(y_score, y_true)), key=lambda t: t[0])
    pos_rank_sum = 0.0
    i = 0
    while i < n:
        j = i
        while j + 1 < n and pairs[j + 1][0] == pairs[i][0]:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0
        for k in range(i, j + 1):
            if pairs[k][1] == 1:
                pos_rank_sum += avg_rank
        i = j + 1
    return float((pos_rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def precision_at_k(ranked_labels: Sequence[int], k: int) -> float:
    if k <= 0:
        return 0.0
    return sum(ranked_labels[:k]) / float(k)


def recall_at_k(ranked_labels: Sequence[int], total_positives: int, k: int) -> float:
    if total_positives <= 0 or k <= 0:
        return 0.0
    return sum(ranked_labels[:k]) / float(total_positives)


def ndcg_at_k(ranked_labels: Sequence[int], k: int) -> float:
    if k <= 0:
        return 0.0
    top = ranked_labels[:k]
    dcg = sum(rel / math.log2(idx + 2.0) for idx, rel in enumerate(top))
    ideal_top = sorted(ranked_labels, reverse=True)[:k]
    idcg = sum(rel / math.log2(idx + 2.0) for idx, rel in enumerate(ideal_top))
    return 0.0 if idcg == 0.0 else dcg / idcg


def catalog_coverage(recommended_lists: Sequence[Sequence[Any]], catalog_size: int) -> float:
    """Fraction of catalog items recommended at least once across evaluated users."""
    if catalog_size <= 0:
        return 0.0
    seen: set[Any] = set()
    for recs in recommended_lists:
        seen.update(recs)
    return len(seen) / float(catalog_size)


def gini_index(counts: Sequence[int | float]) -> float:
    """Standard Lorenz/Gini concentration index in `[0.0, 1.0]` (`0`=uniform, `1`=monopoly)."""
    n = len(counts)
    if n == 0:
        return 0.0
    ordered = sorted(max(0.0, float(c)) for c in counts)
    total = sum(ordered)
    if total <= 0.0:
        return 0.0
    weighted = sum((2 * (idx + 1) - n - 1) * val for idx, val in enumerate(ordered))
    return max(0.0, min(1.0, weighted / (n * total)))


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / float(len(a | b))


def _seniority_score(user_sen: str, item_sen: str) -> float:
    u_sen = user_sen if user_sen in SENIORITY_LEVELS else "mid"
    i_sen = item_sen if item_sen in SENIORITY_LEVELS else "mid"
    return 1.0 - abs(SENIORITY_LEVELS.index(u_sen) - SENIORITY_LEVELS.index(i_sen)) / 2.0


def _build_pair_features(
    user: UserProfile,
    item: CatalogItem,
    tfidf_cos: float,
    pop_norm: float,
) -> list[float]:
    tag_jac = _jaccard(set(user.skills), set(item.tags))
    city_match = 1.0 if user.city == item.city else 0.0
    sen_score = _seniority_score(user.seniority, item.seniority)
    domain_hit = 1.0 if item.domain in user.preferred_domains else 0.0
    return [tfidf_cos, tag_jac, city_match, sen_score, pop_norm, domain_hit]


def _top_k_indices(scores: Sequence[float], k: int) -> list[int]:
    return [idx for idx, _ in sorted(enumerate(scores), key=lambda p: (-p[1], p[0]))[:k]]


def _argsort_desc(scores: Sequence[float]) -> list[int]:
    return [idx for idx, _ in sorted(enumerate(scores), key=lambda p: (-p[1], p[0]))]


def multi_way_recall(
    user: UserProfile,
    items: Sequence[CatalogItem],
    sim_row: Sequence[float],
    popularity_scores: Sequence[float],
    per_channel_k: int = 12,
) -> tuple[list[int], dict[int, list[str]], dict[str, int]]:
    """Combine content (TF-IDF cosine), popularity, and tag-Jaccard recall channels."""
    u_skills = set(user.skills)
    tag_scores = [_jaccard(u_skills, set(item.tags)) for item in items]
    content_top = _top_k_indices(sim_row, per_channel_k)
    pop_top = _top_k_indices(popularity_scores, per_channel_k)
    tag_top = _top_k_indices(tag_scores, per_channel_k)

    union: dict[int, set[str]] = defaultdict(set)
    for idx in content_top:
        union[idx].add("tfidf_cosine")
    for idx in pop_top:
        union[idx].add("popularity")
    for idx in tag_top:
        union[idx].add("tag_overlap")

    merged = sorted(union.keys())
    channels_by_idx = {idx: sorted(union[idx]) for idx in merged}
    channel_counts = {
        "tfidf_cosine": len(content_top),
        "popularity": len(pop_top),
        "tag_overlap": len(tag_top),
        "union": len(merged),
    }
    return merged, channels_by_idx, channel_counts


def generate_synthetic_dataset(
    seed: int = 42,
    num_users: int = 120,
    num_items: int = 80,
) -> tuple[list[UserProfile], list[CatalogItem], list[Interaction]]:
    """Generate deterministic catalog, user profiles (70/30 user-level split), and labels."""
    rng = random.Random(seed)
    domain_names = sorted(DOMAIN_SPECS.keys())

    items: list[CatalogItem] = []
    for idx in range(num_items):
        domain = domain_names[idx % len(domain_names)]
        spec = DOMAIN_SPECS[domain]
        title = rng.choice(spec["titles"])
        city = rng.choice(CITIES)
        seniority = rng.choice(SENIORITY_LEVELS)
        primary_tags = rng.sample(spec["skills"], k=4)
        cross_domain = rng.choice([d for d in domain_names if d != domain])
        cross_tag = rng.choice(DOMAIN_SPECS[cross_domain]["skills"])
        tags = tuple(dict.fromkeys([*primary_tags, cross_tag]))
        text = f"{title} {domain} {city} {seniority} " + " ".join(tags)
        items.append(
            CatalogItem(
                item_id=f"ITEM-{idx + 1:03d}",
                title=title,
                domain=domain,
                city=city,
                seniority=seniority,
                tags=tags,
                text=text,
            )
        )

    split_rng = random.Random(seed + 101)
    user_indices = list(range(num_users))
    split_rng.shuffle(user_indices)
    split_at = int(len(user_indices) * 0.7)
    train_set = set(user_indices[:split_at])

    users: list[UserProfile] = []
    for idx in range(num_users):
        primary = domain_names[idx % len(domain_names)]
        want_secondary = rng.random() < 0.35
        if want_secondary:
            secondary = rng.choice([d for d in domain_names if d != primary])
            pref_domains = (primary, secondary)
            skills = rng.sample(DOMAIN_SPECS[primary]["skills"], k=4) + rng.sample(
                DOMAIN_SPECS[secondary]["skills"], k=2
            )
        else:
            pref_domains = (primary,)
            skills = rng.sample(DOMAIN_SPECS[primary]["skills"], k=5)
        city = rng.choice(CITIES)
        seniority = rng.choice(SENIORITY_LEVELS)
        query_text = f"{city} {seniority} " + " ".join(skills)
        users.append(
            UserProfile(
                user_id=f"USR-{idx + 1:03d}",
                preferred_domains=pref_domains,
                city=city,
                seniority=seniority,
                skills=tuple(dict.fromkeys(skills)),
                query_text=query_text,
                split="train" if idx in train_set else "test",
            )
        )

    interactions: list[Interaction] = []
    for user in users:
        u_skills = set(user.skills)
        for item in items:
            domain_hit = 1.0 if item.domain in user.preferred_domains else 0.0
            tag_jac = _jaccard(u_skills, set(item.tags))
            city_hit = 1.0 if item.city == user.city else 0.0
            sen_fit = _seniority_score(user.seniority, item.seniority)
            logit = -2.85 + 2.4 * domain_hit + 3.2 * tag_jac + 0.85 * city_hit + 0.7 * sen_fit
            logit += rng.gauss(0.0, 0.85)
            prob = 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, logit))))
            label = 1 if rng.random() < prob else 0
            interactions.append(Interaction(user_id=user.user_id, item_id=item.item_id, label=label))

    return users, items, interactions


def _parse_city_seniority(description: str) -> tuple[str, str]:
    tokens = description.split()
    city = next((t for t in tokens if t in CITIES), CITIES[0])
    seniority = next((t for t in tokens if t in SENIORITY_LEVELS), "mid")
    return city, seniority


class HybridRecommender:
    """SQLite-backed multi-way recall + L2 Logistic Regression recommender service."""

    def __init__(
        self,
        db: SingularityDB,
        *,
        seed: int = 42,
        num_users: int = 120,
        num_items: int = 80,
        per_channel_k: int = 12,
        learning_rate: float = 0.25,
        l2_reg: float = 0.5,
        epochs: int = 350,
        use_numpy: bool | None = None,
    ) -> None:
        self.db = db
        self.seed = seed
        self.num_users = num_users
        self.num_items = num_items
        self.per_channel_k = per_channel_k
        self.learning_rate = learning_rate
        self.l2_reg = l2_reg
        self.epochs = epochs
        self.use_numpy = _resolve_use_numpy(use_numpy)
        self._lock = threading.RLock()
        self._trained = False
        self._items: list[CatalogItem] = []
        self._users: list[UserProfile] = []
        self._user_by_id: dict[str, UserProfile] = {}
        self._item_index: dict[str, int] = {}
        self._label_matrix: list[list[int]] = []
        self._vectorizer = TfidfVectorizerLite(use_numpy=self.use_numpy)
        self._item_tfidf: Any = []
        self._pop_norm: list[float] = []
        self._model = LogisticRegressionL2(
            learning_rate=learning_rate,
            l2_reg=l2_reg,
            epochs=epochs,
            use_numpy=self.use_numpy,
        )
        self._last_eval: dict[str, Any] | None = None

    def ensure_seeded(self) -> int:
        """Seed `rec_items` and `rec_interactions` deterministically into `SingularityDB`."""
        item_cnt_row = self.db.query_one("SELECT COUNT(*) AS cnt FROM rec_items")
        inter_cnt_row = self.db.query_one("SELECT COUNT(*) AS cnt FROM rec_interactions")
        item_cnt = int(item_cnt_row["cnt"]) if item_cnt_row else 0
        inter_cnt = int(inter_cnt_row["cnt"]) if inter_cnt_row else 0
        if item_cnt > 0 and inter_cnt > 0:
            return item_cnt

        users, items, interactions = generate_synthetic_dataset(
            seed=self.seed, num_users=self.num_users, num_items=self.num_items
        )
        user_map = {u.user_id: u for u in users}
        ts = time.time()
        with self.db.transaction() as conn:
            conn.executemany(
                """
                INSERT OR IGNORE INTO rec_items
                    (item_id, title, category, tags_json, description, price, popularity_hint, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        it.item_id,
                        it.title,
                        it.domain,
                        json.dumps(list(it.tags), ensure_ascii=False),
                        it.text,
                        0.0,
                        0.0,
                        ts,
                    )
                    for it in items
                ],
            )
            if inter_cnt == 0:
                conn.executemany(
                    """
                    INSERT INTO rec_interactions
                        (user_id, item_id, interaction_type, weight, rating, ts, split)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            inter.user_id,
                            inter.item_id,
                            "click" if inter.label == 1 else "impression",
                            1.0 if inter.label == 1 else 0.0,
                            float(inter.label),
                            ts,
                            user_map[inter.user_id].split,
                        )
                        for inter in interactions
                    ],
                )
        with self._lock:
            self._trained = False
        return len(items)

    def _load_from_db(self) -> tuple[list[UserProfile], list[CatalogItem], list[list[int]]]:
        self.ensure_seeded()
        item_rows = self.db.query_all(
            "SELECT item_id, title, category, tags_json, description FROM rec_items ORDER BY item_id"
        )
        inter_rows = self.db.query_all(
            "SELECT user_id, item_id, weight, rating, split FROM rec_interactions ORDER BY user_id, item_id"
        )

        items: list[CatalogItem] = []
        for r in item_rows:
            desc = str(r["description"] or "")
            city, seniority = _parse_city_seniority(desc)
            items.append(
                CatalogItem(
                    item_id=str(r["item_id"]),
                    title=str(r["title"]),
                    domain=str(r["category"]),
                    city=city,
                    seniority=seniority,
                    tags=tuple(json.loads(r["tags_json"] or "[]")),
                    text=desc,
                )
            )
        item_index = {it.item_id: idx for idx, it in enumerate(items)}

        # Reconstruct deterministic user profiles solely from seed (zero label access!).
        synth_users, _, _ = generate_synthetic_dataset(
            seed=self.seed, num_users=self.num_users, num_items=self.num_items
        )
        synth_map = {u.user_id: u for u in synth_users}
        users_dict: dict[str, UserProfile] = {}
        for r in inter_rows:
            uid = str(r["user_id"])
            if uid not in users_dict:
                if uid in synth_map:
                    su = synth_map[uid]
                    users_dict[uid] = UserProfile(
                        user_id=su.user_id,
                        preferred_domains=su.preferred_domains,
                        city=su.city,
                        seniority=su.seniority,
                        skills=su.skills,
                        query_text=su.query_text,
                        split=str(r["split"]),
                    )
                else:
                    users_dict[uid] = UserProfile(
                        user_id=uid,
                        preferred_domains=("data_eng",),
                        city=CITIES[0],
                        seniority="mid",
                        skills=("python", "sql"),
                        query_text=f"{CITIES[0]} mid python sql",
                        split=str(r["split"]),
                    )
        users = [users_dict[uid] for uid in sorted(users_dict.keys())]
        user_index = {u.user_id: idx for idx, u in enumerate(users)}
        label_matrix = [[0] * len(items) for _ in range(len(users))]
        for r in inter_rows:
            u_i = user_index[str(r["user_id"])]
            i_i = item_index.get(str(r["item_id"]))
            if i_i is None:
                continue
            rating = r["rating"]
            label = 1 if (rating is not None and float(rating) > 0.0) or float(r["weight"] or 0.0) > 0.0 else 0
            label_matrix[u_i][i_i] = label
        return users, items, label_matrix

    def train_and_evaluate(self, *, top_k: int = 5, force: bool = False) -> dict[str, Any]:
        with self._lock:
            if (
                self._trained
                and self._last_eval is not None
                and not force
                and self._last_eval["metrics"]["k"] == top_k
            ):
                return self._last_eval

            users, items, label_matrix = self._load_from_db()
            train_user_ids = [idx for idx, u in enumerate(users) if u.split == "train"]
            test_user_ids = [idx for idx, u in enumerate(users) if u.split == "test"]
            if not train_user_ids or not test_user_ids:
                raise ValueError("Dataset must contain both train and test users")

            vectorizer = TfidfVectorizerLite(use_numpy=self.use_numpy)
            item_tfidf = vectorizer.fit_transform([it.text for it in items])
            user_tfidf = vectorizer.transform([u.query_text for u in users])
            sim_matrix = cosine_similarity_matrix(user_tfidf, item_tfidf, use_numpy=self.use_numpy)

            # Strictly train-only popularity prior with leave-one-user-out (LOO) self subtraction.
            n_items = len(items)
            train_pos_counts = [
                float(sum(label_matrix[u_idx][i_idx] for u_idx in train_user_ids))
                for i_idx in range(n_items)
            ]
            pop_denom = float(max(1, len(train_user_ids)))
            pop_norm = [cnt / pop_denom for cnt in train_pos_counts]
            loo_denom = float(max(1, len(train_user_ids) - 1))

            x_train: list[list[float]] = []
            y_train: list[int] = []
            for u_idx in train_user_ids:
                user = users[u_idx]
                sim_row = sim_matrix[u_idx]
                lbl_row = label_matrix[u_idx]
                for i_idx, item in enumerate(items):
                    own_label = lbl_row[i_idx]
                    loo_pop = (train_pos_counts[i_idx] - own_label) / loo_denom
                    x_train.append(_build_pair_features(user, item, sim_row[i_idx], loo_pop))
                    y_train.append(own_label)

            model = LogisticRegressionL2(
                learning_rate=self.learning_rate,
                l2_reg=self.l2_reg,
                epochs=self.epochs,
                use_numpy=self.use_numpy,
            )
            model.fit(x_train, y_train)

            # Full-pair evaluation strictly on unseen test users.
            x_test: list[list[float]] = []
            y_test: list[int] = []
            tfidf_test: list[float] = []
            pop_test: list[float] = []
            for u_idx in test_user_ids:
                user = users[u_idx]
                sim_row = sim_matrix[u_idx]
                lbl_row = label_matrix[u_idx]
                for i_idx, item in enumerate(items):
                    cos_val = sim_row[i_idx]
                    pop_val = pop_norm[i_idx]
                    x_test.append(_build_pair_features(user, item, cos_val, pop_val))
                    y_test.append(lbl_row[i_idx])
                    tfidf_test.append(cos_val)
                    pop_test.append(pop_val)

            lr_scores = model.predict_proba(x_test)
            auc_lr = compute_roc_auc(y_test, lr_scores)
            auc_tfidf = compute_roc_auc(y_test, tfidf_test)
            auc_pop = compute_roc_auc(y_test, pop_test)

            # Multi-way recall + Top-K metrics + diversity (coverage & Gini) on unseen test users.
            recall_cov: list[float] = []
            pool_sizes: list[int] = []
            lr_p, lr_r, lr_ndcg = [], [], []
            tfidf_p, tfidf_r, tfidf_ndcg = [], [], []
            pop_p, pop_r, pop_ndcg = [], [], []
            lr_rec_lists: list[list[int]] = []
            tf_rec_lists: list[list[int]] = []
            pop_rec_lists: list[list[int]] = []
            lr_exposure = [0] * n_items
            tf_exposure = [0] * n_items
            pop_exposure = [0] * n_items

            for u_idx in test_user_ids:
                user = users[u_idx]
                lbl_row = label_matrix[u_idx]
                total_pos = sum(lbl_row)
                if total_pos == 0:
                    continue
                sim_row = sim_matrix[u_idx]
                cands, _, ch_counts = multi_way_recall(
                    user, items, sim_row, pop_norm, per_channel_k=self.per_channel_k
                )
                pool_sizes.append(ch_counts["union"])
                cand_labels = [lbl_row[i_idx] for i_idx in cands]
                recall_cov.append(sum(cand_labels) / float(total_pos))

                cand_feats = [
                    _build_pair_features(user, items[i_idx], sim_row[i_idx], pop_norm[i_idx])
                    for i_idx in cands
                ]
                c_lr = model.predict_proba(cand_feats)
                c_tf = [sim_row[i_idx] for i_idx in cands]
                c_pop = [pop_norm[i_idx] for i_idx in cands]

                lr_ord = _argsort_desc(c_lr)
                tf_ord = _argsort_desc(c_tf)
                pop_ord = _argsort_desc(c_pop)

                lr_ranked = [cand_labels[i] for i in lr_ord]
                tf_ranked = [cand_labels[i] for i in tf_ord]
                pop_ranked = [cand_labels[i] for i in pop_ord]

                lr_top_items = [cands[i] for i in lr_ord[:top_k]]
                tf_top_items = [cands[i] for i in tf_ord[:top_k]]
                pop_top_items = [cands[i] for i in pop_ord[:top_k]]
                lr_rec_lists.append(lr_top_items)
                tf_rec_lists.append(tf_top_items)
                pop_rec_lists.append(pop_top_items)
                for idx in lr_top_items:
                    lr_exposure[idx] += 1
                for idx in tf_top_items:
                    tf_exposure[idx] += 1
                for idx in pop_top_items:
                    pop_exposure[idx] += 1

                lr_p.append(precision_at_k(lr_ranked, top_k))
                lr_r.append(recall_at_k(lr_ranked, total_pos, top_k))
                lr_ndcg.append(ndcg_at_k(lr_ranked, top_k))

                tfidf_p.append(precision_at_k(tf_ranked, top_k))
                tfidf_r.append(recall_at_k(tf_ranked, total_pos, top_k))
                tfidf_ndcg.append(ndcg_at_k(tf_ranked, top_k))

                pop_p.append(precision_at_k(pop_ranked, top_k))
                pop_r.append(recall_at_k(pop_ranked, total_pos, top_k))
                pop_ndcg.append(ndcg_at_k(pop_ranked, top_k))

            def _mean(vals: Sequence[float]) -> float:
                return round(sum(vals) / len(vals), 4) if vals else 0.0

            self._items = items
            self._users = users
            self._user_by_id = {u.user_id: u for u in users}
            self._item_index = {it.item_id: idx for idx, it in enumerate(items)}
            self._label_matrix = label_matrix
            self._vectorizer = vectorizer
            self._item_tfidf = item_tfidf
            self._pop_norm = pop_norm
            self._model = model
            self._trained = True

            weights = {name: round(float(w), 4) for name, w in zip(FEATURE_NAMES, model.weights_)}
            sample_user = users[test_user_ids[0]]
            sample_rec = self.recommend(user_id=sample_user.user_id, top_k=3)

            self._last_eval = {
                "backend": "numpy" if self.use_numpy else "pure_python",
                "dataset": {
                    "num_users": len(users),
                    "num_items": len(items),
                    "train_users": len(train_user_ids),
                    "test_users": len(test_user_ids),
                    "positive_rate_test": round(sum(y_test) / float(len(y_test)), 4),
                    "vocab_size": len(vectorizer.vocab_),
                    "leakage_guard": "user_level_70_30_split + train_only_popularity + LOO_self_label_subtraction",
                },
                "recall": {
                    "per_channel_k": self.per_channel_k,
                    "avg_candidate_pool_size": _mean(pool_sizes),
                    "recall_coverage": _mean(recall_cov),
                },
                "lr_training": {
                    "epochs": self.epochs,
                    "learning_rate": self.learning_rate,
                    "l2_reg": self.l2_reg,
                    "initial_loss": round(model.loss_history[0], 4),
                    "final_loss": round(model.loss_history[-1], 4),
                    "weights": weights,
                    "bias": round(model.bias_, 4),
                },
                "metrics": {
                    "k": top_k,
                    "lr_ranker": {
                        "auc": round(auc_lr, 4),
                        f"precision@{top_k}": _mean(lr_p),
                        f"recall@{top_k}": _mean(lr_r),
                        f"ndcg@{top_k}": _mean(lr_ndcg),
                        "catalog_coverage": round(catalog_coverage(lr_rec_lists, n_items), 4),
                        "gini_index": round(gini_index(lr_exposure), 4),
                    },
                    "tfidf_baseline": {
                        "auc": round(auc_tfidf, 4),
                        f"precision@{top_k}": _mean(tfidf_p),
                        f"recall@{top_k}": _mean(tfidf_r),
                        f"ndcg@{top_k}": _mean(tfidf_ndcg),
                        "catalog_coverage": round(catalog_coverage(tf_rec_lists, n_items), 4),
                        "gini_index": round(gini_index(tf_exposure), 4),
                    },
                    "popularity_baseline": {
                        "auc": round(auc_pop, 4),
                        f"precision@{top_k}": _mean(pop_p),
                        f"recall@{top_k}": _mean(pop_r),
                        f"ndcg@{top_k}": _mean(pop_ndcg),
                        "catalog_coverage": round(catalog_coverage(pop_rec_lists, n_items), 4),
                        "gini_index": round(gini_index(pop_exposure), 4),
                    },
                },
                "sample_user": {
                    "user_id": sample_user.user_id,
                    "preferred_domains": list(sample_user.preferred_domains),
                    "city": sample_user.city,
                    "skills": list(sample_user.skills),
                    "top3": sample_rec["recommendations"],
                },
            }
            return self._last_eval

    def recommend(
        self,
        *,
        user_id: str | None = None,
        skills: Sequence[str] | None = None,
        city: str | None = None,
        seniority: str = "mid",
        preferred_domains: Sequence[str] | None = None,
        query_text: str | None = None,
        top_k: int = 5,
    ) -> dict[str, Any]:
        with self._lock:
            if not self._trained:
                self.train_and_evaluate(top_k=5)

            k = max(1, min(int(top_k), len(self._items)))
            known_label_row: list[int] | None = None

            if user_id and user_id in self._user_by_id:
                profile = self._user_by_id[user_id]
                u_idx = next(i for i, u in enumerate(self._users) if u.user_id == user_id)
                known_label_row = self._label_matrix[u_idx]
            else:
                parsed_skills = [s.strip().lower() for s in (skills or ()) if s.strip()]
                if not parsed_skills and query_text:
                    parsed_skills = tokenize_text(query_text)
                if not parsed_skills:
                    parsed_skills = ["python", "kafka", "flink", "sql", "scd2"]
                inferred_domains = (
                    tuple(preferred_domains)
                    if preferred_domains
                    else self._infer_domains(parsed_skills)
                )
                q_text = (
                    query_text.strip()
                    if query_text and query_text.strip()
                    else f"{city or '上海'} {seniority} " + " ".join(parsed_skills)
                )
                profile = UserProfile(
                    user_id=user_id or "AD_HOC",
                    preferred_domains=inferred_domains,
                    city=city or "上海",
                    seniority=seniority if seniority in SENIORITY_LEVELS else "mid",
                    skills=tuple(dict.fromkeys(parsed_skills)),
                    query_text=q_text,
                    split="test",
                )

            u_vec = self._vectorizer.transform([profile.query_text])
            sim_row = cosine_similarity_matrix(u_vec, self._item_tfidf, use_numpy=self.use_numpy)[0]
            cands, channels_by_idx, ch_counts = multi_way_recall(
                profile, self._items, sim_row, self._pop_norm, per_channel_k=self.per_channel_k
            )
            cand_feats = [
                _build_pair_features(
                    profile, self._items[i_idx], sim_row[i_idx], self._pop_norm[i_idx]
                )
                for i_idx in cands
            ]
            scores = self._model.predict_proba(cand_feats)
            order = _top_k_indices(scores, k)

            recs: list[dict[str, Any]] = []
            for pos in order:
                cand_idx = cands[pos]
                item = self._items[cand_idx]
                entry: dict[str, Any] = {
                    "item_id": item.item_id,
                    "title": item.title,
                    "domain": item.domain,
                    "city": item.city,
                    "seniority": item.seniority,
                    "tags": list(item.tags),
                    "score": round(float(scores[pos]), 4),
                    "tfidf_cosine": round(float(sim_row[cand_idx]), 4),
                    "recall_channels": channels_by_idx[cand_idx],
                }
                if known_label_row is not None:
                    entry["label"] = int(known_label_row[cand_idx])
                recs.append(entry)

            return {
                "backend": "numpy" if self.use_numpy else "pure_python",
                "profile": {
                    "user_id": profile.user_id,
                    "split": profile.split,
                    "preferred_domains": list(profile.preferred_domains),
                    "city": profile.city,
                    "seniority": profile.seniority,
                    "skills": list(profile.skills),
                },
                "recall_stats": ch_counts,
                "recommendations": recs,
            }

    @staticmethod
    def _infer_domains(skills: Sequence[str]) -> tuple[str, ...]:
        skill_set = {s.lower() for s in skills}
        scored: list[tuple[int, str]] = []
        for domain, spec in DOMAIN_SPECS.items():
            hits = sum(1 for tok in spec["skills"] if tok in skill_set)
            if hits > 0:
                scored.append((hits, domain))
        scored.sort(reverse=True)
        if not scored:
            return ("data_eng",)
        return tuple(d for _, d in scored[:2])

    def list_sample_users(self, limit: int = 20) -> list[dict[str, Any]]:
        self.ensure_seeded()
        rows = self.db.query_all(
            """
            SELECT DISTINCT user_id, split
            FROM rec_interactions
            WHERE split = 'test'
            ORDER BY user_id
            LIMIT ?
            """,
            (max(1, min(int(limit), 50)),),
        )
        synth_users, _, _ = generate_synthetic_dataset(
            seed=self.seed, num_users=self.num_users, num_items=self.num_items
        )
        synth_map = {u.user_id: u for u in synth_users}
        out: list[dict[str, Any]] = []
        for r in rows:
            uid = str(r["user_id"])
            u = synth_map.get(uid)
            out.append(
                {
                    "user_id": uid,
                    "split": r["split"],
                    "city": u.city if u else CITIES[0],
                    "seniority": u.seniority if u else "mid",
                    "preferred_domains": list(u.preferred_domains) if u else ["data_eng"],
                }
            )
        return out
