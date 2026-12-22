# ChatGPT Android 1.2026.342 — API reverse engineering report

## 0. Artifact

- Package: `com.openai.chatgpt`
- Version: `1.2026.342`, versionCode `2634224`, minSdk 29, arm64-v8a
- Bundle: APKM v5 — `base.apk` (106 MB) + 24 split APKs
- Stack: Kotlin + Jetpack Compose + **Valdi** (Snap's JS framework; modules are zstd-compressed and embed readable JS source) + 11 DEX files, R8-obfuscated (`r8-map-id-828e719...`)
- Extraction performed into `C:\Users\Konstantin\apk_re\`:
  - `ext\classes*.dex`, `ext\assets\*.valdimodule`
  - `valdi_src\` — 3896 decompressed JS sources
  - `jadx\bin\jadx.bat` for targeted class decompilation

## 1. Transport / base URLs (production)

| Base | Purpose |
|---|---|
| `https://android.chat.openai.com/backend-api/` | main authenticated backend (chat, files, settings, features) |
| `https://android.chat.openai.com/backend-anon/` | anonymous/unauthenticated variant of the same routes |
| `https://android.chat.openai.com/public-api/` | public endpoints |
| `https://android.chat.openai.com/realtime/` | realtime session bootstrap |
| `https://android.chat.openai.com/ces/v1/telemetry/intake` | client event stream intake |
| `https://android.chat.openai.com/ces/statsc/flush` | stats flush |
| `https://api.openai.com/v1` | public OpenAI API (`/models`, etc.) |
| `https://api.openai.com/auth`, `/profile`, `/mfa`, `/connection_id`, `/onboard` | account identity endpoints |
| `https://auth.openai.com` | Auth0-style OAuth surface |
| `https://auth.api.openai.org/api/accounts/authorize` | alternate authorize host |
| `https://ab.chatgpt.com/v1` | A/B config |
| `https://codex-cloud-backend.chatgpt.com/` + `wss://codex-cloud-backend.chatgpt.com/` | Codex cloud backend / websocket |
| `https://codex-cloud-environments.chatgpt.com/api/` | Codex environments |
| `https://bzr.openai.com/v1/sdk/events` | bazel/telemetry events |

Staging/dev hosts present in the binary: `https://chatgpt-staging.com/backend-api/`, `https://api.openai-staging.com`, `auth.openai.com` staging switch (`useAuth0Staging`), `https://chatgpt-staging.com`.

## 2. Authentication

### OAuth endpoints (auth.openai.com)

- `POST /api/accounts/authorize`
- `POST /api/accounts/authorize/native`
- `POST /api/first_party_authorize/next`
- `POST /oauth/token`
- `POST /oauth/revoke`
- `POST /api/auth/link-session`

Observed Auth0-style credential keys: `com.auth0.access_token`, `com.auth0.id_token`, `com.auth0.refresh_token`, `com.auth0.expires_at`, `com.auth0.scope`, `com.auth0.token_type`.

### Credential storage (Valdi, `oai_authentication_session/src/OAICredentialStore.js`)

Encrypted `PersistentStore`:
- store name: `com.openai.valdi.authenticated_session`
- key: `credential`
- userId / encryption context: `authenticated-session-bootstrap`
- access policy: `ForegroundOnly` when lifecycle is available, otherwise `AnyAppState`
- fails closed if secure storage unavailable

Stored JSON shape:
```json
{
  "accessToken": "...",                 // XOR nativeSessionId
  "nativeSessionId": "...",
  "accountId": "...",
  "session": {
    "version": 1,
    "baseUrl": "https://android.chat.openai.com",
    "expiresAt": 1234567890,
    "accounts": [
      {"id": "...", "name": "...", "accountUserId": "...",
       "planLabel": "...", "isWorkspace": false, "pictureURL": "..."}
    ]
  }
}
```

### Request headers attached by the client

Base/auth:
```
Authorization: Bearer <accessToken>
ChatGPT-Account-Id: <account id>
Cookie: <cookie jar scoped to /backend-api, includes _playintegrity>
```

Session / routing / trace:
```
oai-session-id
x-oai-convo-session-id
x-oai-turn-trace-id
x-conduit-token
X-OpenAI-Target-Path
X-Oai-Chat-Backend
ChatGPT-Residency-Region
Chatgpt-Conv-Owner-ID
Chatgpt-Project-ID
OAI-client-session
OAI-Client-Type
OAI-Device-Id
OAI-Package-Name
OAI-Product-Sku
X-Client-Version
X-Client-Locale
X-Preferred-Locales
X-Platform / X-Platform-Brand / X-Platform-Device / X-Platform-Version / X-Platform-Flavor
X-Device-Tier
X-Is-Debug-Build
X-Is-Backgrounded
x-oai-network-transport
x-oai-response-observed-at
x-request-id
X-Client-Request-Id
```

Bot/abuse controls:
```
OpenAI-Sentinel-Chat-Requirements-Token: <token from chat-requirements>
X-Sentinel-Payload: <payload>
X-Nonce / X-Signature        // DPoP token binding (DPoPSigningKeyUnavailableException present)
```

File upload adds `Content-Type: multipart/form-data; boundary=valdi-...`, `x-ms-blob-type: BlockBlob`, `x-ms-version: 2020-04-08`.

Known cookies: `_playintegrity` (secure, domain rewritten to `/backend-api` path), plus cookie-migration-workspace state.

### Device integrity

- `POST /backend-api/playintegrity`
- `PlayIntegrityTokenGenerator`, `OAI-Device-Id`, `OAIDeviceIntegrity` native module
- Integrity hash (obfuscated class `vmd.n`, classes4.dex):
  `SHA-256({"account_id":<id>,"conversation_id":<opt>,"device_id":<id>,"parent_message_id":<id>})`, lowercase hex.

## 3. Sentinel / proof-of-work gate

`POST /backend-api/sentinel/chat-requirements`, body `{}` (generated client `ChatGPTConversationApiClient.js`):

response decoder:
```json
{
  "token": "<string, required>",
  "turnstile":      {"required": bool} | null,
  "proofofwork":    {"required": bool} | null,
  "so":             {"required": bool} | null
}
```
`so` likely "session origin"/another challenge. Additional route `sentinel/heartbeat`. Headers sent back: `OpenAI-Sentinel-Chat-Requirements-Token`, `X-Sentinel-Payload`.

## 4. Core chat API

### 4.1 Model catalog

`GET /backend-api/models` — query (booleans from decoder):
```
iim=<bool>
supports_model_picker_upgrade_presets=<bool>
```
Response:
```json
{
  "default_model_slug": "gpt-5",
  "models": [{"slug": "<string|null>"}],
  "versions": [{"intelligence_presets": [{"model_slug": "<string|null>"}] | null}]
}
```

### 4.2 Conversation turns (streaming)

Routes (obfuscated class `huz`, classes.dex and `vmd`, classes4.dex):

```
POST /backend-api/f/conversation          <- primary send, SSE stream
POST /backend-api/f/conversation/prepare
POST /backend-api/f/conversation/resume
POST /backend-api/f/conversation/steer
POST /backend-anon/f/conversation
POST /backend-anon/f/conversation/prepare
POST /backend-api/conversation            <- legacy
```

Body fields recovered from DEX strings and serializers:
```
action                        (e.g. "next")
model                         (slug, e.g. "gpt-5")
messages[]                    {author:{role:"user"|"assistant"|"tool",name?},
                               content:{content_type:"text"|"multimodal_text", parts:[]},
                               metadata:{...}}
conversation_id               (optional on first turn)
parent_message_id
stream                        (bool)
timezone_offset_min
conversation_mode
history_and_training_disabled
arkose_token
openai_session_id
suggested_output
attachments / file id refs    (file-service:// or sedimento:// pointers)
integrity / device hash
```
Notable literal: `,"parent_message_id":` appears in obfuscated `vmd.p` (classes4.dex); `parent_message_id` also appears in `kez`, `mp01`, `f5y`. `X-Sentinel-Payload` is set in `p8e` (classes.dex), `c2b`, `sp0`, `lnb`.

SSE worker protocol (`ChatGPTStreamingProtocol.js`) message kinds:
```
PreparedContent, ConversationState, DILResult, Reasoning, Complete, Error, EntityReferences
```
Host commands: `StartPolling`, `StartDirect`, `Cancel`.

### 4.3 Conversation history / CRUD

```
GET    /backend-api/conversations?offset=0&limit=100&order=updated&expand=false&is_archived=false
GET    /backend-api/conversation/{id}
PATCH  /backend-api/conversation/{id}                 body {"title": ...} | {"is_visible": false}
GET    /backend-api/pins?item_type=conversation
POST   /backend-api/pins/conversation/{id}
DELETE /backend-api/pins/conversation/{id}
GET    /backend-api/files/download/{file_id}?conversation_id=<id>
       -> {"status":"success","download_url":"https://..."}
GET    /backend-api/conversation/{id}/message/{msg_id}/dil/view_state
POST   /backend-api/conversation/{id}/message/{msg_id}/genui/refresh_widget
POST   /backend-api/conversation/{id}/interpreter/download
POST   /backend-api/conversation/message_feedback
POST   /backend-api/conversation/message/genui/feedback
POST   /backend-api/conversation/message/writing-blocks/feedback
POST   /backend-api/conversation/message/writing-blocks/magic-edit/suggestions
POST   /backend-api/conversation/message/ask-user-input-v3/next-question
POST   /backend-api/conversation/message/learning-blocks/feedback
POST   /backend-api/conversation/message/pronunciation-blocks/feedback
POST   /backend-api/conversation/message/language-learning-blocks/feedback
GET    /backend-api/conversation/get_images_for_message
GET    /backend-api/prompt_library
GET    /backend-api/composer/items
POST   /backend-api/composer/items/interactions
POST   /backend-api/tbo/...                     (unused.invalid/backend-api/tbo in tests)
```

Conversation detail JSON consumed by `ChatGPTConversationHistoryClient.js`:
```
{conversation_id, current_node, mapping: {<nodeId>: {parent, message:{author:{role},
 content:{content_type, parts:[string | {content_type:"image_asset_pointer",
 asset_pointer, width, height}]}, metadata:{is_visually_hidden_from_conversation,
 is_thinking_preamble_message, is_user_system_message, image_gen_title}}}}}
```

### 4.4 File upload / library

Upload flow (`ChatGPTFileUploadService.js`):

1. `POST /backend-api/files`
```json
{"client_resolved_mime_type":"image/png","entry_surface":"chat_composer",
 "file_name":"...","file_size":123,"mime_resolution_source":"declared_mime",
 "mime_type":"image/png","reset_rate_limits":false,
 "selection_method":"file_picker","timezone_offset_min":-180,
 "use_case":"multimodal" | "ace_upload"}
```
-> `{"status":"success","file_id":"<A-Za-z0-9_-{1,256}>","upload_url":"https://..."}`

2. Upload bytes to `upload_url` (allowlisted hosts: `*.blob.core.windows.net`, `*.blob.storage.azure.net`, `*.amazonaws.com`, `*.oaiusercontent.com`, or same-origin):
   - multipart: `Authorization: Bearer ...`, `ChatGPT-Account-Id`, `Content-Type: multipart/form-data; boundary=valdi-<msgId>`
   - direct blob: `Content-Type: <mime>`, `x-ms-blob-type: BlockBlob`, `x-ms-version: 2020-04-08`

3. `POST /backend-api/files/process_upload_stream`
```json
{"entry_surface":"chat_composer","file_id":"...","file_name":"...",
 "index_for_retrieval":false,"use_case":"multimodal"|"ace_upload"}
```

Other file routes:
```
/files/blob-upload
/files/upload
/files/upload_reservations/{reservation_id}/claim_and_finish
/files/process_upload_stream
/files/import_image
/files/patch_plaintext_file
/files/{file_id}/simple
/files/{file_id}/image_safety_preview
/files/download/{file_id}
/api/library/files/{id}/(content|project-content)
/conversation/{conversation_id}/attachment/{file_id}/download
/files/library                          /files/library/nodes
/files/library/directories              /files/library/directories/{id}
/files/library/directories/path
/files/library/favorites                /files/library/favorites/status
/files/library/favorites/{favorite_id}
/files/library/favorites/conversations/{conversation_id}
/files/library/files/{file_id}          /files/library/files/{file_id}/versions
/files/library/files/{library_file_id}/versions/{version}/restore
/files/library/files/{library_file_id}/content_url
/files/library/files/{library_file_id}/node
/files/library/files/{library_file_id}/move
/files/library/files/{file_id}/deep-research
/files/library/files/{file_id}/deep-research/tools/{tool_name}
/files/library/files/delete-batch
/files/library/image-favorites          /files/library/image-favorites/status
/files/library/recents
/files/library/saved-chat-messages
/files/library/storage/usage
/files/library/trash
/files/library/mounted/dropbox/preview  /files/library/mounted/materialize
```
Error codes seen: `over_user_quota`, `file_too_large`, `file_rejected`, `file_size_mismatch`, `anticipated_file_size_not_found`, `file_corrupted`, `file_zero_bytes`, `file_expired`, `file.processing.cancelled`, `file_not_found`, `image_decode_failed`, `file_negative_bytes`, `file_service_error_unknown_code`, `file_service_error_missing_code`, `file_indexing_failed`, `file_timed_out`, `file_content_not_found`.

### 4.5 Settings / account

```
GET/PATCH /backend-api/settings/user
GET/PATCH /backend-api/settings/account_user_setting
GET/POST  /backend-api/user_system_messages
PATCH     /backend-api/user_system_message_enabled
GET       /backend-api/models
GET       /backend-api/memories
POST      /backend-api/personality_settings_impression
GET       /backend-api/playintegrity
POST      /backend-api/qr-code/action
GET       /backend-api/qr-code/details
POST      /backend-api/apps/availability
GET       /backend-api/67/messaging
POST      /backend-api/messaging/personal-cyber/onboarding
```

### 4.5 Voice / dictation / realtime

```
POST /backend-api/transcribe
POST /backend-anon/transcribe
POST /backend-api/dictation/<op>
WS   subprotocol: chatgpt-dictation
GET  /v1/health/connectivity
/realtime/                                (on android.chat.openai.com)
wss://codex-cloud-backend.chatgpt.com/
```
Dictation-specific headers/strings: `chatgpt-dictation.audio-codecs`, `dictation_session_id`, `subprotocol=chatgpt-dictation`.

## 5. Feature verticals

### Explore / search
```
POST /backend-api/explore/feed/dil
POST /backend-api/explore/feed
POST /backend-api/explore/interactions
POST /backend-api/explore/interactions/batch
POST /backend-api/explore_experimental/generate
POST /backend-api/global/search
GET  /backend-api/sidebar/shop_image
POST /backend-api/shopping/for-you
GET  /backend-api/learning/courses
GET  /backend-api/learning/courses/{courseId}
POST /backend-api/persimmon/evaluate
GET  /backend-api/pages/<page>
```

### Finances / wallet / commerce
```
GET  /backend-api/aip/ledger/profile
GET  /backend-api/aip/ledger/widgets
GET  /backend-api/aip/ledger/institutions
GET  /backend-api/aip/ledger/links
GET  /backend-api/aip/ledger/credit/score
GET  /backend-api/aip/ledger/credit/connection
POST /backend-api/aip/ledger/oauth/start
GET  /backend-api/aip/ledger/oauth/state/{state}
POST /backend-api/aip/ledger/oauth/submit-public-token
POST /backend-api/aip/ledger/funnel-events
POST /backend-api/aip/ledger/credit/verification/start
POST /backend-api/aip/ledger/credit/verification/complete
GET  /backend-api/aip/ledger/tax_documents
GET  /backend-api/aip/ledger/tax_checkup
GET  /backend-api/aip/connectors/links/list_accessible
POST /backend-api/ecosystem/call_mcp
GET  /backend-api/ecosystem/widget
GET  /backend-api/ps/plugins/{plugin}
GET  /backend-api/ps/plugins/canonical-app/{id}
POST /backend-api/ps/mcp
POST /backend-api/report_flow/reasons/commerce_product
POST /backend-api/report_flow/report
```

### Health / family / messaging
```
GET  /backend-api/aip/olympic/chats
GET  /backend-api/aip/olympic/account-connections
POST /backend-api/67/messaging
GET  /backend-api/chat/frontend/v1/saved-entities
POST /backend-api/chat/frontend/v1/saved-entities/remove
GET  /backend-api/chat/frontend/v1/saved-entities/status
GET  /backend-api/chat/frontend/v1/business-profiles/online/by-agent/{id}
POST /backend-api/chat/frontend/v1/business-profiles/resolve
```

### Connectors / apps / widgets
```
POST /backend-api/widget_server_action
POST /backend-api/widget_server_action/public
POST /backend-api/estuary/upload_content_bytes
POST /backend-api/estuary/upload_content_and_finalize
GET  /backend-api/estuary/public_content/enc/<id>
POST /backend-api/multiplayer/documents/{documentId}/admission
GET  /backend-api/beacons_v2
POST /backend-api/phone/...            (/backend-api/phone/calls/{call_id}/)
GET  /api/codex/...                    /backend-api/codex/...
POST /v1/cua
```

## 6. Telemetry / analytics

```
POST /v1/log_event                                  (api.openai.com)
POST https://aw.api.openai.com/api/v2/rum
POST https://aw.api.openai.com/api/v2/spans
GET  /api/v2/logs|rum|spans
POST https://bzr.openai.com/v1/sdk/events
POST https://android.chat.openai.com/ces/v1/telemetry/intake
POST https://android.chat.openai.com/ces/statsc/flush
```
Sentry DSNs embedded (ingest.us.sentry.io, project 4504301879492608 / 4506613529051136). Datadog (`x-datadog-*`), Statsig (`x-statsig-region`), Bitdrift (`x-bitdrift-api-key`), Firebase Installations `v1/`.

## 7. Third-party APIs in the binary

- Stripe: `https://api.stripe.com/v1/...` (payment intents, elements sessions, 3DS2, financial connections, consumers/link, customer center), `https://hooks.stripe.com/three_d_secure/authenticate`
- RevenueCat: `https://api.revenuecat.com/`, `api-paywalls`, `api-diagnostics`, `rcbilling/v1/subscribers/%s/products?id=%s`, `https://rev.cat/auth`
- Mapbox: `https://api.mapbox.com/mapbox-gl-js/v3.18.0/...`, searchbox v1 category
- Plaid: `https://api-production.8-lives-cat.io/`, `https://analytics.plaid.com/sentry/api/563/store/`
- hCaptcha: `https://js.hcaptcha.com/1/api.js`
- Persona, VGS, Google APIs (auth scopes, Firebase), Experian SDK

## 8. Tooling notes / how to reproduce

```powershell
# extract APKM
python -c "import zipfile; zipfile.ZipFile('base.apkm').extract('base.apk', 'out')"

# decompress Valdi modules (zstd, entries: \x00\x00\x80<path>\x00\x00\x00<4b>\x00\x00\x80<content>)
python valdi.py

# single-class decompile with jadx
jadx.bat --single-class vmd --single-class-output vmd.java ext\classes4.dex
```

Artifacts left in `C:\Users\Konstantin\apk_re\`:
- `API_REVERSE.md` (this file)
- `valdi_src\` — 3896 JS source files
- `ext\` — DEX + compressed Valdi modules
- `OAIAPIService.java`, `vmd.java`, `huz.java`, `hy.java` — targeted decompiles
- `mine_out.txt`, `refs.txt`, `found.txt`, `jadx.log` — scan logs

## 9. Confidence notes

- Confirmed directly from string pools / decompiled code: base URLs, all paths listed, header names, model-catalog and chat-requirements schemas, file-upload schema, credential store shape, sentinel fields, integrity hash.
- Reconstructed from field-name strings and public ChatGPT backend conventions: full `POST /backend-api/f/conversation` body (the exact serializer is in an R8-renamed class; field names are present in the DEX but the ordered serializer was not fully decompiled after JADX stalled at 35%). Treat optional flags as best-effort until captured from a live request.
