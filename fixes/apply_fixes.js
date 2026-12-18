/*
 * Applies remediations for findings F-01 to F-07 to the compiled Juice Shop
 * artifacts inside the running Docker container.
 *
 * Usage (from host):
 *   docker cp fixes/apply_fixes.js juice-shop:/juice-shop/apply_fixes.js
 *   docker exec juice-shop /nodejs/bin/node /juice-shop/apply_fixes.js
 *   docker restart juice-shop
 *
 * See remediation.md for the corresponding source-level fixes.
 */
const fs = require('fs')

function patch (file, oldStr, newStr, label) {
  const s = fs.readFileSync(file, 'utf8')
  const count = s.split(oldStr).length - 1
  if (count !== 1) {
    throw new Error(`${label}: expected 1 occurrence in ${file}, found ${count}`)
  }
  fs.writeFileSync(file, s.replace(oldStr, newStr))
  console.log(`PATCHED ${label}: ${file}`)
}

// ---------- F-02a: login SQL injection ----------
patch(
  '/juice-shop/build/routes/login.js',
  "models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: user_1.UserModel, plain: true })",
  'models.sequelize.query("SELECT * FROM Users WHERE email = :email AND password = :password AND deletedAt IS NULL", { replacements: { email: String(req.body.email || \'\'), password: security.hash(String(req.body.password || \'\')) }, model: user_1.UserModel, plain: true })',
  'F-02a login parameterized query'
)

// ---------- F-02b: search SQL injection ----------
patch(
  '/juice-shop/build/routes/search.js',
  "models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)",
  'models.sequelize.query("SELECT * FROM Products WHERE ((name LIKE :pattern OR description LIKE :pattern) AND deletedAt IS NULL) ORDER BY name", { replacements: { pattern: `%${criteria}%` } })',
  'F-02b search parameterized query'
)

// ---------- F-03: basket IDOR ----------
patch(
  '/juice-shop/build/routes/basket.js',
  "            const id = req.params.id;\n            const basket = await basket_1.BasketModel.findOne({ where: { id }, include: [{ model: product_1.ProductModel, paranoid: false, as: 'Products' }] });",
  "            const user = security.authenticatedUsers.from(req);\n            if (!user || !user.data || !user.data.id) {\n                res.status(401).json({ error: 'Unauthenticated' });\n                return;\n            }\n            const id = Number(req.params.id);\n            if (!Number.isInteger(id) || id <= 0) {\n                res.status(400).json({ error: 'Invalid basket id' });\n                return;\n            }\n            const basket = await basket_1.BasketModel.findOne({ where: { id, UserId: user.data.id }, include: [{ model: product_1.ProductModel, paranoid: false, as: 'Products' }] });\n            if (!basket) {\n                res.status(404).json({ error: 'Basket not found' });\n                return;\n            }",
  'F-03 basket ownership check'
)

// ---------- F-04: verbose error handler ----------
patch(
  '/juice-shop/build/server.js',
  '    app.use(verify.errorHandlingChallenge());\n    app.use(errorhandler());',
  "    app.use(verify.errorHandlingChallenge());\n    app.use((err, req, res, next) => {\n        console.error(err);\n        if (res.headersSent) {\n            return next(err);\n        }\n        const status = typeof err?.status === 'number' && err.status >= 400 && err.status < 600 ? err.status : 500;\n        res.status(status).json({ error: status === 404 ? 'Not found' : 'Internal server error' });\n    });",
  'F-04 generic error handler'
)

// ---------- F-01: disable /ftp directory listing ----------
patch(
  '/juice-shop/build/server.js',
  "    app.use('/ftp', serveIndexMiddleware, (0, serve_index_1.default)('ftp', { icons: true })); // vuln-code-snippet vuln-line directoryListingChallenge",
  "    app.use('/ftp', (req, res) => { res.status(404).json({ error: 'Not found' }); });",
  'F-01 disable /ftp directory listing'
)

// ---------- F-01: fixed file server ----------
fs.writeFileSync('/juice-shop/build/routes/fileServer.js', `"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.servePublicFiles = servePublicFiles;
const node_path_1 = require("node:path");
const security = require("../lib/insecurity");
const ALLOWED_FILES = new Set(['acquisitions.md', 'legal.md', 'incident-support.kdbx']);
const FTP_ROOT = node_path_1.resolve('ftp');
function servePublicFiles() {
    return (req, res, next) => {
        if (!security.authenticatedUsers.from(req)) {
            return res.status(401).json({ error: 'Unauthenticated' });
        }
        const raw = req.params.file || '';
        if (!raw || raw.includes('/') || raw.includes('\\\\') || raw.includes('..') || /%00|%2e|%2f|%5c/i.test(raw)) {
            return res.status(403).json({ error: 'Invalid file name' });
        }
        const file = node_path_1.basename(raw);
        if (!ALLOWED_FILES.has(file)) {
            return res.status(403).json({ error: 'File not allowed' });
        }
        const resolved = node_path_1.resolve(FTP_ROOT, file);
        if (!resolved.startsWith(FTP_ROOT + node_path_1.sep)) {
            return res.status(403).json({ error: 'Invalid path' });
        }
        res.sendFile(resolved);
    };
}
`)
console.log('PATCHED F-01 fileServer.js')

// ---------- F-05: DOM XSS search query ----------
patch(
  '/juice-shop/frontend/dist/frontend/main.js',
  'this.searchValue=this.sanitizer.bypassSecurityTrustHtml(t)',
  'this.searchValue=t',
  'F-05 remove bypassSecurityTrustHtml on search query'
)

// ---------- F-06: eliminate marsdb $where command injection ----------
patch(
  '/juice-shop/build/routes/showProductReviews.js',
  "db.reviewsCollection.find({ $where: 'this.product == ' + id })",
  'db.reviewsCollection.find({ product: id })',
  'F-06 reviews lookup without $where'
)
patch(
  '/juice-shop/build/routes/trackOrder.js',
  "db.ordersCollection.find({ $where: `this.orderId === '${id}'` })",
  'db.ordersCollection.find({ orderId: id })',
  'F-06 order lookup without $where'
)
patch(
  '/juice-shop/build/routes/chat.js',
  "return await db.reviewsCollection.find({ $where: 'this.product == ' + productId });",
  'return await db.reviewsCollection.find({ product: productId });',
  'F-06 chat reviews lookup without $where'
)

// ---------- F-07: enforce RS256 in token verification ----------
patch(
  '/juice-shop/build/lib/insecurity.js',
  'const verify = (token) => token ? jws_1.default.verify(token, exports.publicKey) : false;',
  "const verify = (token) => {\n    if (!token) return false;\n    try {\n        const decoded = jws_1.default.decode(token);\n        if (!decoded || !decoded.header || decoded.header.alg !== 'RS256') return false;\n        return jws_1.default.verify(token, exports.publicKey);\n    } catch {\n        return false;\n    }\n};",
  'F-07 enforce RS256 algorithm'
)

console.log('ALL PATCHES APPLIED')
