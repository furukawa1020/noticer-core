# ローカルHTTP通知実験の再現

Python 3.11以降で、リポジトリをインストールした環境から実行する。

```sh
python tools/run_notification_study.py artifacts/k32/report.json
python tools/check_notification_study.py artifacts/k32/report.json
```

外部ネットワーク、ウェアラブル、個人データやDockerを必要としない。
二つの受信サービスは同一プロセス内の異なるループバックHTTPポートで
動かし、保存先と受領ログを分離する。ソケットの宛先、生成時刻、
実行ディレクトリは証拠に含めない。観測単位は論理スロットである。
レポート検査はHTTPを再実行するのではなく、登録入力と保存済み観測の
整合性を復元する。収集元の署名や実行の真正性までは保証しない。
