# free-nodes-sub

自动合并、去重两个公开免费节点上游，生成一份 Clash / Mihomo 可导入的订阅。

## 订阅地址

```
https://cdn.jsdelivr.net/gh/kaneki649717/free-nodes-sub@main/sub.yaml
```

## 上游

- https://github.com/zhuhaiuk/free-nodes （`clash_config.yaml`）
- https://github.com/free-nodes/v2rayfree （`sub`）

## 工作原理

- GitHub Actions 每 30 分钟（每小时 17 分、47 分）运行一次 `scripts/sync.py`；
- 脚本重新抓取两个上游，转换 v2rayfree 分享链接、去重、合并，并更新 `sub.yaml` / `meta.json`；
- 内容无变化时不提交；每次运行后调用 jsDelivr 的 purge 接口刷新 CDN 缓存，客户端点「更新订阅」即可拿到最新一批节点。

生成参数与统计见 `meta.json`。免费节点来自公开渠道，随时可能失效。
