# Juice Shop – Vulnerability Remediation Notes

> Target app: OWASP Juice Shop (local Docker container at `http://localhost:3000`)
> Reference source: `/juice-shop/` inside the container
> These are intentionally vulnerable training endpoints; the fixed code below shows how each flaw would be remediated in production.

## Findings overview

| ID | Title | Category | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|---|
| F-01 | Sensitive data exposure via unauthenticated `/ftp/` directory listing + extension-filter bypass | A05 Misconfig / A01 Broken Access Control | High | 7.5 | Confirmed |
| F-02 | SQL injection → authentication bypass (admin account takeover) | A03 Injection | Critical | 10.0 | Confirmed |
| F-03 | IDOR on `/rest/basket/{id}` — cross-user basket disclosure | A01 Broken Access Control | High | 8.1 | Confirmed |
| F-04 | Verbose error messages / stack trace disclosure | A05 Security Misconfiguration | Medium | 5.3 | Confirmed |
| F-05 | DOM-based XSS via search query parameter | A03 Injection | Medium | 6.1 | Confirmed |
| F-06 | Vulnerable component: marsdb command injection (no fix available) | A06 Vulnerable Components | Critical | 9.8 | Confirmed in dependency tree |
| F-07 | Vulnerable component: outdated jsonwebtoken/jws/base64url chain | A07 Auth Failures / A06 Vulnerable Components | Medium | 5.3 | Confirmed dependency version |

---

## F-01 – Unauthenticated `/ftp/` directory listing + extension-filter bypass

**Flawed code (`server.ts`)**

```ts
/* /ftp directory browsing and file download */
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
app.use('/ftp/quarantine/:file', serveQuarantineFiles())
```

**Flawed code (`routes/fileServer.ts`)**

```ts
export function servePublicFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = params.file
    if (!file.includes('/')) {
      verify(file, res, next)
    } else {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    }
  }

  function verify (file: string, res: Response, next: NextFunction) {
    // VULNERABLE: extension check happens BEFORE poison-null-byte truncation
    if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
      file = security.cutOffPoisonNullByte(file)
      // VULNERABLE: arbitrary files under ftp/ are served, e.g. package.json.bak
      res.sendFile(path.resolve('ftp/', file))
    } else {
      res.status(403)
      next(new Error('Only .md and .pdf files are allowed!'))
    }
  }

  function endsWithAllowlistedFileType (param: string) {
    return param.endsWith('.md') || param.endsWith('.pdf')
  }
}
```

Problems:
1. `serveIndex('ftp')` exposes a browsable directory index without authentication.
2. `package.json.bak%2500.md` passes the `.md` check, then `cutOffPoisonNullByte()` truncates it to `package.json.bak` and serves it.
3. Sensitive backup/config files (`package.json.bak`, `coupons_2013.md.bak`, `suspicious_errors.yml`, `encrypt.pyc`, `acquisitions.md`) live in `ftp/`.
4. No path-containment check beyond rejecting `/` (backslashes/encoded separators/traversal variants not covered).

**Fixed code (`server.ts`)**

```ts
/* /ftp: no directory listing; authenticated, allowlisted download only */
app.get('/ftp', (req, res) => {
  res.status(404).json({ error: 'Not found' })
})
app.use('/ftp/:file', security.isAuthorized(), servePublicFiles())
```

**Fixed code (`routes/fileServer.ts`)**

```ts
import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

const ALLOWED_FILES = new Set([
  'acquisitions.md',
  'legal.md',
  'incident-support.kdbx'
])
const FTP_ROOT = path.resolve('ftp')

export function servePublicFiles () {
  return (req: Request, res: Response, next: NextFunction) => {
    const raw = req.params.file ?? ''

    // Reject encoded separators, null bytes and traversal sequences outright
    if (
      !raw ||
      raw.includes('/') ||
      raw.includes('\\') ||
      raw.includes('..') ||
      /%00|%2e|%2f|%5c/i.test(raw)
    ) {
      return res.status(403).json({ error: 'Invalid file name' })
    }

    const file = path.basename(raw)
    if (!ALLOWED_FILES.has(file)) {
      return res.status(403).json({ error: 'File not allowed' })
    }

    const resolved = path.resolve(FTP_ROOT, file)
    if (!resolved.startsWith(FTP_ROOT + path.sep)) {
      return res.status(403).json({ error: 'Invalid path' })
    }

    res.sendFile(resolved)
  }
}
```

Why this is safe: directory indexing is removed, downloads require authentication, only an exact allowlist of filenames is served, null bytes/encoded traversal are rejected before any decoding/truncation, and path containment is verified. Remove sensitive backup/artifact files from `ftp/` as well.

---

## F-02 – SQL Injection → authentication bypass (admin account takeover)

Two SQL injection points exist:

| Endpoint | Route file | Vulnerable code |
|---|---|---|
| `POST /rest/user/login` | `routes/login.ts` | Email/password interpolated into raw SQL |
| `GET /rest/products/search?q=` | `routes/search.ts` | Search term interpolated into raw SQL `LIKE` clause |

Root cause: user-controlled input is concatenated directly into a SQL string passed to `sequelize.query()`. Attackers can inject SQL syntax (e.g. `' OR 1=1--`) to bypass authentication, dump other tables via `UNION SELECT`, or read the schema.

Fix: always use **parameterized queries** (or ORM query methods with bound parameters). Never concatenate input into SQL.

### F-02a – Authentication bypass (`routes/login.ts`)

**Flawed code**

```ts
return (req: Request, res: Response, next: NextFunction) => {
  // VULNERABLE: email and password hash are string-interpolated into raw SQL
  models.sequelize.query(
    `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`,
    { model: UserModel, plain: true }
  )
    .then((authenticatedUser) => {
      const user = utils.queryResultToJson(authenticatedUser)
      if (user.data?.id) {
        afterLogin(user.data, res, next)
      } else {
        res.status(401).send(res.__('Invalid email or password.'))
      }
    }).catch((error: Error) => {
      next(error)
    })
}
```

Example payload in the email field: `' OR 1=1--` — makes the `WHERE` clause match the first user row (often admin) without knowing the password.

**Fixed code**

```ts
return (req: Request, res: Response, next: NextFunction) => {
  const email = String(req.body.email || '')
  const passwordHash = security.hash(String(req.body.password || ''))

  // FIXED: bound parameters via Sequelize replacements
  models.sequelize.query(
    `SELECT * FROM Users
     WHERE email = :email
       AND password = :password
       AND deletedAt IS NULL`,
    {
      replacements: { email, password: passwordHash },
      model: UserModel,
      plain: true
    }
  )
    .then((authenticatedUser) => {
      const user = utils.queryResultToJson(authenticatedUser)
      if (user.data?.id) {
        afterLogin(user.data, res, next)
      } else {
        res.status(401).send(res.__('Invalid email or password.'))
      }
    }).catch(() => {
      // Do not leak SQL error details to the client
      next(new Error('Authentication failed'))
    })
}
```

### F-02b – Product search SQL injection (`routes/search.ts`)

**Flawed code**

```ts
export function searchProducts () {
  return (req: Request, res: Response, next: NextFunction) => {
    let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
    criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)

    // VULNERABLE: criteria is interpolated directly into the SQL string
    models.sequelize.query(
      `SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`
    )
      .then(([products]: any) => {
        for (let i = 0; i < products.length; i++) {
          products[i].name = req.__(products[i].name)
          products[i].description = req.__(products[i].description)
          if (typeof products[i].alternateImages === 'string') {
            products[i].alternateImages = JSON.parse(products[i].alternateImages)
          }
        }
        res.json(utils.queryResultToJson(products))
      }).catch((error: Error) => {
        next(error)
      })
  }
}
```

Example payload for `q`: `')) UNION SELECT id,email,password,1,1,1,1,1,1,1,1,1,1 FROM Users--`

**Fixed code**

```ts
export function searchProducts () {
  return (req: Request, res: Response, next: NextFunction) => {
    let criteria: string = req.query.q === 'undefined' ? '' : String(req.query.q ?? '')
    criteria = criteria.length <= 200 ? criteria : criteria.substring(0, 200)

    // FIXED: LIKE pattern is built in JS, but passed as a bound parameter
    models.sequelize.query(
      `SELECT * FROM Products
       WHERE ((name LIKE :pattern OR description LIKE :pattern) AND deletedAt IS NULL)
       ORDER BY name`,
      { replacements: { pattern: `%${criteria}%` } }
    )
      .then(([products]: any) => {
        for (let i = 0; i < products.length; i++) {
          products[i].name = req.__(products[i].name)
          products[i].description = req.__(products[i].description)
          if (typeof products[i].alternateImages === 'string') {
            products[i].alternateImages = JSON.parse(products[i].alternateImages)
          }
        }
        res.json(utils.queryResultToJson(products))
      }).catch((error: Error) => {
        next(error)
      })
  }
}
```

ORM alternative (`ProductModel.findAll`):

```ts
import { Op, type WhereOptions } from 'sequelize'
import { ProductModel } from '../models/product'

const where: WhereOptions = {
  [Op.and]: [
    {
      [Op.or]: [
        { name: { [Op.like]: `%${criteria}%` } },
        { description: { [Op.like]: `%${criteria}%` } }
      ]
    },
    { deletedAt: null }
  ]
}

const products = await ProductModel.findAll({ where, order: [['name', 'ASC']] })
```

Why this is safe: input is never part of the SQL text; placeholders are bound by Sequelize. Table/column/operator names are fixed in code. Generic errors plus input length limits reduce abuse and leakage.

---

## F-03 – IDOR on `/rest/basket/{id}` (cross-user basket disclosure)

**Flawed code (`routes/basket.ts`)**

```ts
export function retrieveBasket () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const id = req.params.id
      // VULNERABLE: fetches any basket by numeric ID without checking ownership
      const basket = await BasketModel.findOne({
        where: { id },
        include: [{ model: ProductModel, paranoid: false, as: 'Products' }]
      })
      /* jshint eqeqeq:false */
      challengeUtils.solveIf(challenges.basketAccessChallenge, () => {
        const user = security.authenticatedUsers.from(req)
        const isValidId = id && id !== 'undefined' && id !== 'null' && id !== 'NaN'
        return user && isValidId && user.bid && user?.bid != parseInt(id, 10)
      })
      if (((basket?.Products) != null) && basket.Products.length > 0) {
        for (let i = 0; i < basket.Products.length; i++) {
          basket.Products[i].name = req.__(basket.Products[i].name)
        }
      }
      res.json(utils.queryResultToJson(basket))
    } catch (error) {
      next(error)
    }
  }
}
```

Any authenticated user can request `/rest/basket/2`, `/rest/basket/3`, etc. and read other customers' cart contents.

**Fixed code**

```ts
export function retrieveBasket () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const user = security.authenticatedUsers.from(req)
      if (!user?.data?.id) {
        return res.status(401).json({ error: 'Unauthenticated' })
      }

      const id = Number(req.params.id)
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ error: 'Invalid basket id' })
      }

      // FIXED: scope the lookup to the authenticated owner
      const basket = await BasketModel.findOne({
        where: { id, UserId: user.data.id },
        include: [{ model: ProductModel, paranoid: false, as: 'Products' }]
      })
      if (!basket) {
        // 404 avoids confirming existence of another user's basket
        return res.status(404).json({ error: 'Basket not found' })
      }

      if (((basket?.Products) != null) && basket.Products.length > 0) {
        for (let i = 0; i < basket.Products.length; i++) {
          basket.Products[i].name = req.__(basket.Products[i].name)
        }
      }

      res.json(utils.queryResultToJson(basket))
    } catch (error) {
      next(error)
    }
  }
}
```

Also enforce the same ownership check on all basket sub-routes (`/rest/basket/:id/checkout`, `/rest/basket/:id/coupon/:coupon`, basket item PUT/DELETE) and consider an `authorizeBasketOwner` middleware applied before them.

---

## F-04 – Verbose error messages / stack trace disclosure

**Flawed code (`server.ts`)**

```ts
// errorhandler requires us from overwriting a string property on it's module ...
const errorhandler = require('errorhandler')
// ...
app.use(verify.errorHandlingChallenge())
app.use(errorhandler())
// ...
errorhandler.title = `${config.get<string>('application.name')} (Express ${utils.version('express')})`
```

`errorhandler` renders HTML with the full error message, route path, file path, and stack trace whenever `NODE_ENV` is not `production`. Routes also pass raw `Error` objects (including SQL/file-system errors) to `next(error)`.

Example exposed response: `Error: ENOENT: no such file or directory, stat '/juice-shop/ftp/<blocked-file>'` with framework/version details.

**Fixed code (`server.ts`)**

```ts
import type { Request, Response, NextFunction } from 'express'

app.use((err: any, req: Request, res: Response, next: NextFunction) => {
  // Log full detail server-side only
  logger.error({ err, path: req.originalUrl, method: req.method })

  if (res.headersSent) {
    return next(err)
  }

  const status = typeof err?.status === 'number' && err.status >= 400 && err.status < 600
    ? err.status
    : 500

  // Generic client response: no stack, no file paths, no SQL messages, no versions
  res.status(status).json({
    error: status === 404 ? 'Not found' : 'Internal server error'
  })
})
```

Additional hardening:
- Remove `errorhandler` from production dependencies/imports entirely; if needed for local debugging, guard with `if (process.env.NODE_ENV === 'development')`.
- Ensure `NODE_ENV=production` in the Docker runtime.
- Catch route-level errors and return generic messages (e.g. `'Invalid email or password.'`) instead of forwarding raw library errors.
- Disable framework fingerprinting headers (`X-Powered-By` is already disabled; render errors as JSON rather than Express HTML error pages).
- Treat malformed-input errors (bad JSON, invalid IDs) with explicit 400 responses rather than leaking parser internals.

---

## F-05 – DOM-based XSS via search query parameter

**Flawed code (`frontend/src/app/search-result/search-result.component.ts`)**

```ts
public searchValue?: SafeHtml
// ...
filterTable () {
  let queryParam: string = this.route.snapshot.queryParams.q
  if (queryParam) {
    queryParam = queryParam.trim()
    this.ngZone.runOutsideAngular(() => {
      this.io.socket().emit('verifyLocalXssChallenge', queryParam)
    })
    this.dataSource.filter = queryParam.toLowerCase()
    // VULNERABLE: raw query param marked as trusted HTML
    this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
    // ...
  }
}
```

**Flawed template (`search-result.component.html`)**

```html
<span id="searchValue" [innerHTML]="searchValue"></span>
```

Payload: `/#/search?q=<iframe src="javascript:alert(`xss`)"></iframe>` or `<img src=x onerror=alert(1)>` executes because the value is explicitly marked trusted and rendered through `[innerHTML]`.

**Fixed code**

TypeScript:

```ts
public searchValue?: string
// ...
filterTable () {
  let queryParam: string = this.route.snapshot.queryParams.q
  if (queryParam) {
    queryParam = queryParam.trim()
    this.dataSource.filter = queryParam.toLowerCase()
    // FIXED: keep as plain string; never bypass Angular sanitization
    this.searchValue = queryParam
    // ... gridDataSource subscription unchanged
  } else {
    this.dataSource.filter = ''
    this.searchValue = undefined
    this.emptyState = false
  }
}
```

Template (preferred – interpolation escapes everything):

```html
<span id="searchValue">{{ searchValue }}</span>
```

If HTML formatting is genuinely required, sanitize through a strict allowlist (e.g. DOMPurify or Angular's sanitizer on plain strings) — never `bypassSecurityTrustHtml` on user input. Remove the unused `SafeHtml` import and `DomSanitizer` injection if no longer needed. Also add a CSP (`script-src 'self'` with nonces/hashes, no `unsafe-inline`) as defense in depth. The same `bypassSecurityTrustHtml` anti-pattern exists for product descriptions (`trustProductDescription`) and should be remediated identically.

---

## F-06 – Vulnerable component: marsdb command injection (no fix available)

**Flawed dependency (`package.json`)**

```json
"marsdb": "^0.6.11"
```

No fixed release exists for the vulnerable `marsdb` version; it is unmaintained and evaluates query selectors such as `$where` as JavaScript, enabling server-side command injection when user input reaches the selector.

**Flawed code (`data/mongodb.ts`)**

```ts
// @ts-expect-error FIXME due to non-existing type definitions for MarsDB
import * as MarsDB from 'marsdb'

export const reviewsCollection = new MarsDB.Collection('posts')
export const ordersCollection = new MarsDB.Collection('orders')
```

**Flawed usage (`routes/showProductReviews.ts`, `routes/trackOrder.ts`, `routes/chat.ts`)**

```ts
// VULNERABLE: id interpolated into a $where JavaScript expression
db.reviewsCollection.find({ $where: 'this.product == ' + id })
// ...
db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
// ...
return await db.reviewsCollection.find({ $where: 'this.product == ' + productId })
```

**Fixed approach – remove marsdb entirely**

1. Uninstall and remove the dependency:

```bash
npm uninstall marsdb
npm audit --omit=dev
```

2. Define Sequelize models for the data previously stored in MarsDB (`ReviewModel`, `OrderModel`) alongside the existing SQLite models, and use parameterized ORM queries:

```ts
// models/review.ts
import { Table, Column, Model, DataType, AllowNull } from 'sequelize-typescript'

@Table({ tableName: 'Reviews', timestamps: true, paranoid: true })
export class ReviewModel extends Model {
  @Column({ type: DataType.STRING })
  declare author: string

  @AllowNull(false)
  @Column({ type: DataType.TEXT })
  declare comment: string

  @Column({ type: DataType.INTEGER })
  declare rating: number

  @Column({ type: DataType.INTEGER })
  declare ProductId: number
}
```

```ts
// routes/showProductReviews.ts – fixed
import { ReviewModel } from '../models/review'

const reviews = await ReviewModel.findAll({
  where: { ProductId: id }, // bound parameter via Sequelize
  order: [['createdAt', 'DESC']]
})
```

```ts
// routes/trackOrder.ts – fixed
import { OrderModel } from '../models/order'

const order = await OrderModel.findOne({
  where: { orderId: id } // bound parameter; no $where/eval
})
```

3. Migrate the remaining collection call sites (`createProductReviews`, `likeProductReviews`, `updateProductReviews`, `orderHistory`, `order`, `dataExport`, `metrics`, `chat`) to the new models.
4. Never use `$where`, `eval`, `new Function`, or string-concatenated selectors anywhere. If a document store is genuinely required, replace marsdb with a maintained store (e.g. MongoDB with strict input validation, or SQLite/Sequelize as above) rather than trying to patch marsdb.
5. Add `npm audit` / Dependabot / SCA checks to CI so unmaintained vulnerable dependencies are flagged.

---

## F-07 – Vulnerable component: outdated `jsonwebtoken` / `jws` / `base64url` chain

**Flawed dependency versions (`package.json` / `package-lock.json`)**

```json
"jsonwebtoken": "0.4.0",
"express-jwt": "0.1.3",
"jws": "^0.2.6",
"base64url": "0.0.6"
```

These legacy versions are affected by known JWT/JWS issues (algorithm confusion / `alg: none` / signature verification weaknesses, fixed in modern releases). The application also verifies tokens with `jws.verify(token, publicKey)` directly without restricting the accepted algorithm.

**Flawed code (`lib/insecurity.ts`)**

```ts
import jwt from 'jsonwebtoken'
import jws from 'jws'
// ...
export const authorize = (user = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })
export const verify = (token: string) => token ? (jws.verify as ((token: string, secret: string) => boolean))(token, publicKey) : false
export const decode = (token: string) => { return jws.decode(token)?.payload }
```

**Fixed dependency versions (`package.json`)**

```json
"jsonwebtoken": "^9.0.2",
"express-jwt": "^8.4.1",
"jws": "^4.0.0"
```

Remove direct `base64url` usage/dependency if present (modern transitive versions are patched); regenerate `package-lock.json` and run:

```bash
npm install
npm audit --omit=dev
npm dedupe
```

**Fixed code (`lib/insecurity.ts`)**

```ts
import jwt, { type JwtPayload } from 'jsonwebtoken'
// ...

export const authorize = (user = {}) =>
  jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })

export const verify = (token?: string): boolean => {
  if (!token) return false
  try {
    // FIXED: pin the accepted algorithm and verify signature + expiry
    jwt.verify(token, publicKey, { algorithms: ['RS256'] })
    return true
  } catch {
    return false
  }
}

export const decode = (token: string): JwtPayload | undefined => {
  const decoded = jwt.decode(token)
  return decoded && typeof decoded === 'object' ? decoded : undefined
}
```

**Route usage fixes**

```ts
// routes/authenticatedUsers.ts
import jwt from 'jsonwebtoken'
const decoded = jwt.verify(token, publicKey, { algorithms: ['RS256'] })

// lib/insecurity.ts – updateAuthenticatedUsers()
jwt.verify(token, publicKey, { algorithms: ['RS256'] }, (err, decoded) => {
  if (err === null && (decoded as JwtPayload)?.data !== undefined) {
    authenticatedUsers.put(token, decoded as any)
    res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'strict' })
  }
})
```

**Additional JWT hardening**
- Always pass `algorithms: ['RS256']` to `jwt.verify`; never allow `none` or HMAC algorithms with an RSA key.
- Never call `decode` for authorization decisions — only after successful `verify`.
- Store tokens in `httpOnly`, `Secure`, `SameSite` cookies or memory instead of `localStorage` where feasible.
- Shorten token lifetime and implement key rotation; do not commit the private key to source control.
- Run `npm audit` in CI and enable Dependabot/Renovate; pin and monitor transitive `jws`/`base64url` versions in the lockfile.

---

### General prevention checklist

1. Use parameterized queries / ORM query builders for every query; never concatenate input into SQL.
2. Deny by default on file-serving routes: no directory index, exact allowlist, path containment, reject encoded traversal/null bytes.
3. Enforce object-level authorization (ownership checks) on every resource ID route; return 404 for non-owned resources.
4. Return generic client errors; log details server-side only; never expose stack traces or framework versions.
5. Never use `bypassSecurityTrustHtml` on user input; use Angular interpolation or strict sanitization + CSP.
6. Remove unmaintained/vulnerable dependencies; keep SBOM/SCA and `npm audit` in CI.
7. Pin JWT verification algorithms, upgrade auth libraries, and store tokens securely.
8. Add automated security regression tests for each finding (SQLMap/ZAP scans or unit/integration tests with known payloads).
