# Harbor 离线私有镜像仓库部署指南（`singularity-os`）

> **范围说明**：面向纯内网 / 封网环境（政企、工业或园区机房），配合 Jenkins (`infra/jenkins/Jenkinsfile`) + GitLab + K8s/Helm (`infra/helm/singularity-chart/`) 构建闭环镜像与 Truth-Gate 发布流水线。本文为标准离线运维参考手册，并非本机已运行集群。

## 1. 离线安装包与前置条件

- 建议主机：Ubuntu 22.04 LTS / Kylin V10 SPx，4C 8G+，独立数据盘 `/data/harbor`（≥ 200GB）。
- 从有网中转机下载 Harbor **offline installer**：
  - `harbor-offline-installer-v2.x.x.tgz`
  - 使用 `sha256sum` 校验完整性后，通过物理介质或安全渡槽导入内网。
- 预装工具：`docker`、`docker compose v2`、`openssl`。

## 2. 生成私有 CA 与 Harbor TLS 证书（含 SAN）

```bash
mkdir -p /data/harbor/certs && cd /data/harbor/certs

# 1) 私有根 CA
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -sha512 -days 3650 \
  -subj "/C=CN/ST=Shanghai/O=SingularityPlatform/CN=SingularityRootCA" \
  -key ca.key -out ca.crt

# 2) Harbor 服务端证书
openssl genrsa -out harbor.key 4096
openssl req -new -sha512 \
  -subj "/C=CN/ST=Shanghai/O=SingularityPlatform/CN=harbor.internal.example" \
  -key harbor.key -out harbor.csr

cat > v3.ext <<'EOF'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = harbor.internal.example
DNS.2 = harbor
EOF

openssl x509 -req -sha512 -days 825 \
  -extfile v3.ext \
  -CA ca.crt -CAkey ca.key -CAcreateserial \
  -in harbor.csr -out harbor.crt
```

将 `ca.crt` 分发至 Jenkins Agent 与所有 K8s Worker 节点的系统信任库（Ubuntu: `/usr/local/share/ca-certificates/` + `update-ca-certificates`；Kylin/RHEL: `/etc/pki/ca-trust/source/anchors/` + `update-ca-trust`），并重启 containerd / Docker。

## 3. 配置与离线安装

```bash
tar -xzf harbor-offline-installer-v2.x.x.tgz -C /opt
cd /opt/harbor
cp harbor.yml.tmpl harbor.yml
```

核心修改项：

- `hostname: harbor.internal.example`
- `https.port: 443`、`https.certificate` 与 `https.private_key` 指向 `/data/harbor/certs/harbor.{crt,key}`
- `data_volume: /data/harbor`
- `harbor_admin_password` 与 `database.password` 必须替换为强口令（切勿保留默认值）

```bash
./install.sh --with-trivy   # 离线包内置 Trivy DB 时可启用镜像漏洞扫描
```

## 4. 项目、Robot Account 与 Kubernetes Pull Secret

1. 创建私有项目 `platform`。
2. 为 Jenkins 创建 **Project Robot Account**（最小权限：`Push Repository` + `Pull Repository`），保存为 Jenkins 凭据 `harbor-robot`。
3. 为 K8s 创建只读 Robot Account（仅 `Pull`），并在命名空间 `singularity-os` 中创建 `harbor-pull-secret`：

```bash
kubectl -n singularity-os create secret docker-registry harbor-pull-secret \
  --docker-server=harbor.internal.example \
  --docker-username='robot$k8s-puller' \
  --docker-password='<from-vault-or-prompt>'

kubectl -n singularity-os create secret generic singularity-os-secret \
  --from-literal=jwt-secret='<random-32plus-bytes>' \
  --from-literal=webhook-secret='<random-32plus-bytes>'
```

## 5. 基础镜像摆渡、GC 与灾备

- **基础镜像导入**：有网机拉取 `python:3.11-slim`、`redis:7.4-alpine`、`neo4j:5-community`、`apache/kafka:3.9.0`、`clickhouse/clickhouse-server:24.8`、`percona/percona-xtradb-cluster:8.0` 后 `docker save` 成 tar 包，内网 `docker load && docker tag && docker push harbor.internal.example/base/...`。
- **Tag 保留与 GC**：保留最近 10 个版本与 `release-*` 标签，每周低峰执行垃圾回收释放磁盘。
- **备份**：定期快照 `/data/harbor/database`、`harbor.yml` 与证书私钥；镜像仓库底层挂载独立 RAID/对象存储。
- **排查**：优先检查 `docker compose -f /opt/harbor/docker-compose.yml ps`、`core.log` 及磁盘/inode 使用率。
