# `infra/rust_ext` — PyO3 可选加速扩展 (`singularity_rs`)

该 crate 为 `singularity-os` 提供高频 CPU 热点操作的可选 Rust 加速实现：

- `normalize_text` / `batch_normalize_texts`：高吞吐批量文本清洗（去除零宽字符、CRLF/CR 归一化、空白折叠）
- `fnv1a_hash_hex`：归一化后的 64-bit FNV-1a 内容指纹，用于切片去重
- `diff_summary`：无外部依赖的行级去重 diff 统计
- `validate_dag`：确定性 Kahn 拓扑排序与环检测器（与 `singularity.brain.orchestrator` 语义一致）

## 编译与校验方式

### 1. 纯 Rust 核心类型检查与单元测试（零外部 crate，离线可跑）

```bash
cd infra/rust_ext
cargo check --offline --all-targets
cargo test --offline
```

> 说明：Windows 开发机若未安装 Visual Studio C++ Build Tools（`link.exe` 指向 Git 自带工具），`cargo check --offline --all-targets` 可完成完整语法与类型检查（含 `#[cfg(test)]`），而二进制链接与 `cargo test` 需在 Linux CI（见 `.github/workflows/ci.yml`）或已安装 MSVC Build Tools 的环境中执行。

### 2. 构建 PyO3 Python 扩展（需 `maturin` 与 crates.io 下载 `pyo3 0.22`）

```bash
pip install maturin
cd infra/rust_ext
maturin develop --release
```

未编译该扩展时，`singularity-os` 主体保持 100% 纯 Python 标准库运行，零报错、零强制依赖。
