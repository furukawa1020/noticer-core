# 合成・検査の経路

```mermaid
flowchart TD
  Domain["公開契約・観測者・履歴"]
  Domain --> Restricted["少数列から開始"]
  Restricted --> Price["全局所候補の価格を評価"]
  Price -->|改善列あり| Restricted
  Price -->|改善列なし| Verify["独立検査: 全合法局所計画"]
  Domain --> Subset["四履歴に制限"]
  Subset -->|独立に上限確認| Join["厳密値が一致するか"]
  Domain -->|八履歴の方策を再生| Join
  Verify --> Value["同じ有限モデルの厳密値"]
  Join --> Value
```

切れた探索や不正な入力から値を出力しない。二つの経路は同じ
モデルを検査するが、必要な証拠と計算経路が異なる。
