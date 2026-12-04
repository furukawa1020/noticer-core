# 合成データでの再現

リポジトリをインストールした環境で次のコマンドを実行する。
JSONには実行時刻や壁時計時間を入れない。

```bash
python tools/run_receipt_sparse_study.py artifacts/k30/report.json --grid --proof artifacts/k30/extension.json --priced-proof artifacts/k30/priced.json
python tools/check_receipt_sparse_extension.py artifacts/k30/extension.json
python tools/check_receipt_glue_proof.py artifacts/k30/priced.json
node studio/scripts/check-receipt-sparse-data.mjs artifacts/k30/report.json
```

チェッカーの終了コードは、検査済みが `0`、入力不正または証拠棄却が
`2`、検査予算打切りが `3`。打切りを成功の根拠にしない。
別の予算で検査するには `--max-work` を明示する。
