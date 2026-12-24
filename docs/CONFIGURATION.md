# Configuration

Settings are environment variables. A file `.env` in the working directory is read as well; real environment
variables win.

| Variable | Default | Meaning |
|---|---|---|
| `CSPM_ENVIRONMENT` | `production` | `development` allows a missing secret and the cookie over HTTP |
| `CSPM_SECRET_KEY` | none | Required in production, at least 32 random characters. Signs session and CSRF tokens; changing it ends all sessions |
| `CSPM_DATABASE_URL` | `sqlite:///./data/cspm.db` | SQLAlchemy URL, `sqlite:///...` or `postgresql+psycopg://...` |
| `CSPM_HOST`, `CSPM_PORT` | `127.0.0.1`, `8102` | Listening address |
| `CSPM_ALLOWED_HOSTS` | `["127.0.0.1","localhost"]` | Accepted `Host` headers, as JSON |
| `CSPM_TRUSTED_PROXIES` | `[]` | Addresses or networks of reverse proxies whose `X-Forwarded-For` is believed, as JSON |
| `CSPM_COOKIE_SECURE` | on, except in development | `Secure` on the session cookie and the HSTS header |
| `CSPM_FRONTEND_DIST` | `frontend/dist` | Directory of the built user interface |
| `CSPM_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. Logs are JSON lines on standard error |
| `CSPM_SESSION_IDLE_MINUTES` | `30` | A session ends after this time without a request |
| `CSPM_SESSION_ABSOLUTE_HOURS` | `12` | A session ends after this time in any case |
| `CSPM_LOGIN_MAX_FAILURES` | `5` | Attempts per name and address before the first wait. Other limits are multiples, see SECURITY.md |
| `CSPM_LOGIN_WINDOW_MINUTES` | `15` | Quiet period after which failures are forgotten, and the longest wait |
| `CSPM_MAX_UPLOAD_MB` | `25` | Size of one uploaded file, at most 25 |
| `CSPM_LIVE_SCANS` | `true`; `false` in `.env.example` and Docker Compose | `false` hides and refuses the collection from real accounts |
| `CSPM_CHOKE_POINTS_VERIFIED` | `12` | How many candidate fixes are recomputed after a scan |
| `CSPM_CHOKE_POINT_SECONDS` | `120` | Time limit for that; the page says when it was reached |

Cloud credentials are not settings of this product. The AWS, Azure and Google libraries find them as usual
(environment, profile, workload identity). For AWS, an endpoint set with `AWS_ENDPOINT_URL` is honoured by
the library.
