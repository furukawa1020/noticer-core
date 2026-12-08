# 最小履歴証拠の再現

リポジトリをインストールした環境で、以下を実行する。

```bash
python tools/run_receipt_support_study.py artifacts/k31
python tools/check_receipt_support.py artifacts/k31/visible.json
python tools/check_receipt_support.py artifacts/k31/joint.json
node studio/scripts/check-receipt-support-data.mjs artifacts/k31/report.json
```

二つのチェッカー呼出しは合成器を起動しない。終了コードは検査済みが
`0`、入力不正または棄却が `2`、部分集合の検査予算打切りが `3`。
レポートと証拠には時刻、パス、ユーザー由来データを含めず、
生成物はバージョン管理に入れない。
