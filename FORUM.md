# 可选的论坛处理器

## Host 证据来源

受信采集方把独立核实的事实快照原子写到私有 `evidence/<issue>-<tag>-<sha>.json`，最多 16 KiB，建议权限 0400。文件名和内容必须同时匹配固定项目和候选。**不能把 Cell 自报结果直接转成可信快照**。首版采集器从这一只读导出读取事实，需上游单独提供，无法据此保证远端实时状态。未确认的字段省略。下面仅示范字段类型，时间和标识为虚构示例。

```json
{
  "repo": "example/forum", "issue": 17, "tag": "v1.2.3",
  "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "captured_at": "2030-01-01T10:00:00Z",
  "issue_verified": true,
  "tag_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "release_readiness": "ready", "blocked_by": [],
  "release_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "ci_passed_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "migration_expected": "none", "migration_observed": "none",
  "ledger_restore": ["window", "seats", "packs"],
  "rollback_compatible": true, "receipt_sha": "none"
}
```

- 核对 Issue 身份、Tag 解引用、Release Readiness 和仍未完成的 Blocked by，放行记录与成功 CI 均须绑定完整 SHA。检查失败用不匹配值，缺少证据省略字段。迁移分别提供手册摘要和实测 SHA-256，确认无迁移才可同填 none。ledger_restore 按示例顺序列出实际验证可恢复的表。回退要求已有兼容性证据。
- 仅确认无既有发布回执才能填 receipt_sha 为 none。存在同 SHA 回执则优先返回 ALREADY_RELEASED，永不生成新决策卡。其余快照要求 captured_at 在最近一小时。静态通过仅供人工另行核验，不表示可以上线。
