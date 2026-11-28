# local-alb

ALB の `authenticate-cognito` アクションの代わりを、ローカルで務める Go 製のリバースプロキシです。本番では ALB + Cognito の後ろに置くアプリを、ローカルでも同じヘッダを受け取る形で開発・検証できます。

```
Browser ─▶ local-alb ─────────────▶ backend (自分のアプリ)
             │  x-amzn-oidc-data         ← ALB と同じ形式で ES256 署名 (鍵はローカル)
             │  x-amzn-oidc-accesstoken  ← 本物の Cognito アクセストークン
             │  x-amzn-oidc-identity     ← 本物の sub
             └─▶ 本物の Cognito (Hosted UI / Managed Login でログイン)
```

- Cognito との通信は本物です。認可コードフロー、ID トークンの検証、userInfo、refresh token による更新を実際に行います
- backend に渡すヘッダは ALB と同じ形式です。違うのは、`x-amzn-oidc-data` を署名する鍵だけです
- 不正なヘッダを backend に送る機能があります。署名者違い、改ざん、`alg=none` などのシナリオを選ぶと、そのヘッダが backend に届きます。backend が正しく拒否するかを確かめられます
- `inspect` は参照用の backend で、受け取ったヘッダを全項目検証して画面に表示します

仕様は [Authenticate users using an Application Load Balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/listener-authenticate-users.html) に合わせています。

## まず試す (AWS なし)

```sh
go run . dev
# ブラウザで http://localhost:8080/ を開く
#   → mock Cognito のログイン画面 → inspect の検証ダッシュボード
# http://localhost:8080/_localalb/ でシナリオを切り替える
```

`dev` は次の 3 つを起動します。

- local-alb (:8080)
- inspect (:8081)
- mock Cognito (:9000)

## 本物の Cognito で使う

### 1. Cognito 側の準備

ALB で使うのと同じ条件でアプリクライアントを用意します。

- クライアントシークレットあり。本物の ALB はシークレット必須
- OAuth フローは認可コードグラント。スコープには `openid` を含め、必要に応じて `email` `profile` を加える
- 許可されたコールバック URL に `http://localhost:8080/oauth2/idpresponse` を追加する。Cognito は `localhost` に限り http を許可する
- (任意) 許可されたサインアウト URL に `http://localhost:8080/_localalb/` を追加する
- ユーザープールにドメインを設定する

### 2. 起動

```sh
export BACKEND=http://127.0.0.1:3000           # 自分のアプリ
export AWS_REGION=ap-northeast-1
export COGNITO_USER_POOL_ID=ap-northeast-1_XXXXXXXXX
export COGNITO_DOMAIN=my-prefix                # プレフィックス / ホスト名 / URL のどれでも
export COGNITO_CLIENT_ID=xxxxxxxx
export COGNITO_CLIENT_SECRET=xxxxxxxx
export SCOPE="openid email"                    # ALB のリスナールールに設定する scope と揃える
go run . run
```

### 3. backend 側の設定

backend が ALB 公開鍵の取得先 URL を設定で変えられるようにしておき、ローカルでは local-alb を向けます。

| 項目 | 本番 (ALB) | ローカル (local-alb) |
|---|---|---|
| 公開鍵 URL | `https://public-keys.auth.elb.{region}.amazonaws.com/{kid}` | `http://localhost:8080/_localalb/keys/{kid}` |
| signer (ALB ARN) | 本物の ARN | 起動時に表示されるダミー ARN。`ALB_ARN` で変更できる |
| iss / client | 同じ値 | 同じ値 |

署名鍵は `.local-alb/alb-key.pem` に保存し、再起動しても kid は変わりません。

検証の手本が必要なら、`go run . inspect` を backend にすると、届いたヘッダの検証結果が見られます。

## ALB の挙動をどこまで再現しているか

| 項目 | 再現内容 |
|---|---|
| 未認証時の処理 | Cognito `/oauth2/authorize` に 302 リダイレクトする。パラメータは state、nonce、`AWSALBAuthNonce` Cookie |
| コールバック | `/oauth2/idpresponse` (固定)。state と Cookie の照合、15 分のログインタイムアウト、トークン交換、ID トークンの検証 (署名、iss、aud、nonce)、userInfo の取得 |
| セッション | `AWSELBAuthSessionCookie-0`。Cookie の期限は 7 日、セッションの期限は `SESSION_TIMEOUT` (既定 7 日) |
| アクセストークン失効時 | refresh token でトークンと user claims を更新する。失敗したら再認証 |
| サイズ上限 | user claims とアクセストークンの合計が 11KB を超えると 500 を返す |
| backend への転送 | Host を保持する。`X-Forwarded-For/Proto/Port` と `X-Amzn-Trace-Id` を付ける。クライアントが送った `x-amzn-oidc-*` は捨てて付け直す |
| `x-amzn-oidc-data` | ES256 で署名する。ヘッダは `alg` `kid` `signer` `iss` `client` `exp`、payload は userInfo の応答そのまま。base64url で padding あり |
| リスナールールの分岐 | `SKIP_AUTH_PATHS` は認証アクションのないルール。`DENY_UNAUTH_PATHS` は `OnUnauthenticatedRequest=deny` (401)、`ALLOW_UNAUTH_PATHS` は `allow`。末尾 `*` で前方一致 |
| ログアウト | backend が `AWSELBAuthSessionCookie-0` を期限切れにすると、未ログイン扱いになる。本物と同じ |

### 本物の ALB と違う点・未確認の点

- **署名鍵と signer**: ローカルの鍵とダミー ARN を使う。backend の設定で切り替える必要がある
- **`x-amzn-oidc-data` の `exp`**: ドキュメントに有効期間の記載がない。既定ではリクエストごとに「今 + 2 分」とし、`DATA_TOKEN_TTL` で変えられる。実際の値は本物の ALB で確認すること
- **認証なしのルールでクライアント送信の `x-amzn-oidc-*` をどう扱うか**: ドキュメントに記載がない。`SKIP_AUTH_PATHS` ではそのまま backend に通す。これは backend にとって厳しい側の想定
- **セッション Cookie の中身**: 本物は暗号化したセッションを最大 4 分割した Cookie にする。ここではランダムな ID を 1 つ入れるだけで、セッションはメモリにあるため再起動すると消える
- HTTPS 終端と ALB 属性 (`drop_invalid_header_fields` など) は再現していない

## ヘッダ改変シナリオ

ログインした状態で `/_localalb/` から選ぶと、以降のリクエストに反映されます。1 回だけ試すなら `X-LocalALB-Scenario: <name>` ヘッダを付けます。

```sh
# ブラウザの Cookie を使わずに試す例 (Cookie はブラウザの開発者ツールから取得)
curl -s http://localhost:8080/api/me -H 'Cookie: AWSELBAuthSessionCookie-0=...' -H 'X-LocalALB-Scenario: wrong-signer'
```

| シナリオ | 内容 | backend は |
|---|---|---|
| `genuine` | 本物と同じヘッダ | 受け入れる |
| `no-padding` | padding なし | 受け入れる |
| `no-legacy-headers` | identity と accesstoken なし | 受け入れる |
| `spoofed-forward-headers` | 正しいヘッダに `X-Forwarded-User: admin` などを混ぜる | 受け入れる。ただし偽装ヘッダは使わない |
| `expired` / `wrong-signer` / `tampered` / `rogue-key` / `alg-none` / `alg-hs256` / `unknown-kid` / `wrong-client` / `wrong-issuer` | data トークンの不正 | 拒否する |
| `identity-mismatch` / `missing-data` / `duplicate-data` | ヘッダの不整合 | 拒否する |
| `access-rogue-key` / `access-tampered` | アクセストークンの不正 | 拒否する |

## 設定 (`run`)

| 変数 | 既定 | 説明 |
|---|---|---|
| `BACKEND` | 必須 | 転送先 |
| `AWS_REGION` / `COGNITO_USER_POOL_ID` | 必須 | iss の組み立てに使う |
| `COGNITO_DOMAIN` | 必須 | `my-prefix`、`auth.example.com`、`https://...` のいずれか |
| `COGNITO_CLIENT_ID` / `COGNITO_CLIENT_SECRET` | ID は必須 | |
| `SCOPE` | `openid` | ALB の既定値と同じ |
| `LISTEN_ADDR` | `127.0.0.1:8080` | |
| `SESSION_COOKIE_NAME` | `AWSELBAuthSessionCookie` | |
| `SESSION_TIMEOUT` | `168h` | |
| `DATA_TOKEN_TTL` | `2m` | |
| `SKIP_AUTH_PATHS` / `DENY_UNAUTH_PATHS` / `ALLOW_UNAUTH_PATHS` | (空) | カンマ区切り。末尾 `*` で前方一致 |
| `ALB_KEY_FILE` | `.local-alb/alb-key.pem` | |
| `ALB_ARN` | ダミー | signer に入る値 |
| `PUBLIC_BASE_URL` | リクエストから導出 | redirect_uri の基準 URL。リバースプロキシの後ろに置く場合に使う |
| `COGNITO_ISSUER` / `COGNITO_JWKS_URL` | 導出 | mock を使うときなど |

予約パスは次のとおりで、これ以外はすべて backend に転送します。

- `/oauth2/idpresponse`: 本物の ALB と同じコールバック
- `/_localalb/`: 状態表示、シナリオ切替、公開鍵の配信、テスト用のログアウトやトークン失効

## inspect (参照用 backend)

`go run . inspect` で起動します。受け取ったヘッダを検証して `/_auth/` に結果を表示します。`UPSTREAM` を設定すると、検証を通ったリクエストに `X-Auth-Request-*` を付けて、さらに奥へ転送するゲートとしても動きます。設定項目は `go run . inspect -h` で確認できます。本物の ALB の後ろに `MODE=report` で置けば、実機が送るヘッダの確認にも使えます。

## テスト

```sh
go test ./...
```

mock Cognito を相手に、次の内容を通しで確認します。

- ログインフロー
- 本物と同じヘッダが検証を通ること
- 全シナリオの判定結果
- refresh
- リスナールールの分岐
- 偽造した state の拒否
