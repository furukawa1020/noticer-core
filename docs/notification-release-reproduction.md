# 合成通知の公開資料を再現する

インストールした作業環境から、合成通知の三資料を先に生成して検査する。

```sh
python tools/run_notification_study.py artifacts/public-notification/report.json
python tools/run_notification_capacity.py artifacts/public-notification/shared.json
python tools/run_notification_correlation.py artifacts/public-notification/correlation.json
python tools/check_notification_study.py artifacts/public-notification/report.json
python tools/check_notification_extensions.py artifacts/public-notification/shared.json artifacts/public-notification/correlation.json
python tools/notification_release.py build artifacts/public-notification
python tools/notification_release.py check artifacts/public-notification
node studio/scripts/check-notification-release.mjs artifacts/public-notification
```

比較では、期限を満たさなかったペアも分母に残す。同点を方式の優位性と
数えない。観測列が一致しても、片方または両方が未配信の例があるため、
画面では一致と期限達成を別々に表示する。壁時計時刻ではなく論理枠の
観測であり、商用通知基盤を測った結果ではない。
