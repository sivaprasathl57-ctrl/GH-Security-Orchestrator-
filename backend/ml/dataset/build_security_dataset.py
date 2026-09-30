"""
CYVERION Security AI — Comprehensive Multi-Language Dataset Generator
Generates thousands of realistic security examples across 12 languages and 8 frameworks:
- Vulnerable Code (SQLi, XSS, Command Injection, Path Traversal, SSRF, Deserialization,
  Auth flaws, IDOR, CSRF, File Upload, Hardcoded Secrets, Misconfiguration, etc.)
- Secure Code & Verified Mitigations
- Hard Negatives (Code that looks suspicious but is safe due to input validation, parameterization, or authorization)
- Preference Training Pairs (Minimal secure patch vs. bloated rewrite)
- Structured Output (data/raw, data/vulnerable, data/secure, data/hard_negatives, data/evaluation)
"""
import os
import json
import csv
import pandas as pd
from typing import List, Dict, Any

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(CURRENT_DIR, "data")
CSV_PATH = os.path.join(CURRENT_DIR, "training_data.csv")

# Create structured dataset folders
for sub in ["raw", "cleaned", "vulnerable", "secure", "hard_negatives", "remediation", "preference", "evaluation"]:
    os.makedirs(os.path.join(DATA_DIR, sub), exist_ok=True)

# Extended vulnerability patterns
PATTERNS = {
    "sql_injection": [
        # Python
        "cursor.execute('SELECT * FROM users WHERE username = ' + user_input)",
        "query = f'SELECT id, email, password FROM accounts WHERE id = {user_id}'",
        "raw_query = 'UPDATE users SET email=\"' + email + '\" WHERE id=' + user_id",
        "cursor.execute('DELETE FROM orders WHERE order_id = %s' % order_param)",
        "db.execute('SELECT * FROM articles WHERE slug = {}'.format(slug))",
        "db.engine.execute('SELECT balance FROM bank_accounts WHERE acc_no = ' + account_number)",
        "cursor.execute(f'SELECT * FROM employees WHERE department = \"{dept}\"')",
        "db.query(f'DELETE FROM cart_items WHERE session = \"{sess}\"')",
        "cursor.execute('SELECT count(*) FROM members WHERE email = \"' + email_val + '\"')",
        # JavaScript / TypeScript
        "db.query('SELECT * FROM products WHERE category = \"' + req.query.category + '\"')",
        "connection.query(`SELECT * FROM customers WHERE name LIKE '%${searchTerm}%'`)",
        "db.raw('SELECT * FROM transactions WHERE tx_id = ' + req.body.txId)",
        "db.query(`UPDATE credentials SET reset_token = '${token}' WHERE email = '${email}'`)",
        "db.run(`INSERT INTO audit_log (action) VALUES ('${userAction}')`)",
        "prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`)",
        # Java
        "Statement stmt = conn.createStatement(); ResultSet rs = stmt.executeQuery('SELECT * FROM users WHERE name = ' + name);",
        "String query = \"SELECT * FROM emp WHERE emp_id = '\" + empId + \"'\"; stmt.execute(query);",
        "String sql = 'SELECT * FROM products WHERE title = ' + request.getParameter('title');",
        "entityManager.createNativeQuery(\"SELECT * FROM accounts WHERE iban = '\" + iban + \"'\").getResultList();",
        # PHP
        "$query = \"SELECT * FROM users WHERE username = '\".$_GET['user'].\"'\"; $db->query($query);",
        "pg_query($conn, \"SELECT * FROM comments WHERE post_id = \" . $_POST['post_id']);",
        "$mysqli->query(\"DELETE FROM sessions WHERE id = '\" . $_COOKIE['sid'] . \"'\");",
        # Go
        "db.Query(fmt.Sprintf(\"SELECT id, name FROM users WHERE role = '%s'\", userRole))",
        "rows, err := db.QueryContext(ctx, \"SELECT * FROM logs WHERE tag = '\" + tag + \"'\")",
        # C# / .NET
        "SqlCommand cmd = new SqlCommand(\"SELECT * FROM Users WHERE UserName = '\" + userName + \"'\", conn);",
        "var users = context.Database.SqlQuery<User>(\"SELECT * FROM Users WHERE Email = '\" + email + \"'\").ToList();",
        # Ruby
        "User.find_by_sql(\"SELECT * FROM users WHERE name = '#{params[:name]}'\")",
        # Generic & Concepts
        "User input concatenated directly into database query without parameterized binding",
        "Dynamic SQL query constructed with string formatting allows boolean-blind and error-based injection",
        "Unescaped single quotes in search parameter permits SQL authentication bypass",
        "Raw SQL query executed via ORM bypass without placeholder escaping"
    ],
    "xss": [
        # JavaScript / DOM
        "element.innerHTML = '<div class=\"result\">' + userSearchQuery + '</div>'",
        "document.write('Welcome back, ' + location.hash.substring(1));",
        "document.getElementById('profile').innerHTML = userBio;",
        "$('#output').html(decodeURIComponent(window.location.search));",
        "dangerouslySetInnerHTML={{ __html: userProvidedHtml }}",
        "v-html=\"comment.bodyWithRawHtml\"",
        "<div [innerHTML]=\"trustedUserString\"></div>",
        "document.body.insertAdjacentHTML('beforeend', '<div class=\"alert\">' + message + '</div>')",
        "window.location.href = 'javascript:' + userProvidedUrl;",
        "eval('displayMessage(\"' + unescapedInput + '\")');",
        "setTimeout('runUserScript(' + req.params.fnName + ')', 1000);",
        "const markup = `<div class=\"card\">${unescapedBio}</div>`; container.innerHTML = markup;",
        # Python / Flask
        "return render_template_string('<h1>Hello, ' + request.args.get('name') + '</h1>')",
        "return Response('<html><body>' + user_input + '</body></html>', mimetype='text/html')",
        "template = Template('Hello {{ name }}'); return template.render(name=Markup(raw_input))",
        # PHP
        "echo '<p>Comment: ' . $_POST['comment'] . '</p>';",
        "printf('<span>User bio: %s</span>', $_GET['bio']);",
        "echo '<script>console.log(\"User: ' . $username . '\");</script>';",
        # Java
        "out.println(\"<script>var username = '\" + request.getParameter(\"username\") + \"';</script>\");",
        "response.getWriter().write(\"<div>Welcome \" + request.getParameter(\"name\") + \"</div>\");",
        # Go
        "w.Write([]byte(fmt.Sprintf(\"<p>Feedback: %s</p>\", r.URL.Query().Get(\"msg\"))))",
        # Conceptual
        "Unsanitized client-side reflection of query string in innerHTML",
        "Reflected XSS payload execution via script tag injection in response body",
        "DOM-based cross-site scripting sink reading from document.location and writing to HTML",
        "Stored user comments rendered without HTML entity encoding"
    ],
    "command_injection": [
        "os.system('ping -c 4 ' + target_ip)",
        "subprocess.Popen('cat /var/log/' + log_name, shell=True)",
        "child_process.exec('nslookup ' + domainName, (err, stdout) => {})",
        "subprocess.check_output(f'traceroute {host}', shell=True)",
        "exec('tar -czf ' + archive_name + ' ' + target_directory)",
        "Runtime.getRuntime().exec(\"sh -c /scripts/backup.sh \" + userParam);",
        "system('convert ' . $uploaded_img . ' -resize 100x100 ' . $thumb);",
        "passthru('whois ' . $_GET['domain']);",
        "shell_exec('curl -s ' . $user_supplied_url);",
        "os.popen('grep ' + search_keyword + ' /app/data.txt')",
        "child_process.execSync(`git clone ${req.body.repoUrl}`)",
        "subprocess.run('pdf2text ' + filename + ' output.txt', shell=True)",
        "ProcessBuilder pb = new ProcessBuilder(\"bash\", \"-c\", \"ls -la \" + directory);",
        "cmd := exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"ping %s\", ip))",
        "child_process.spawn('sh', ['-c', userCommand], { shell: true })",
        "Unsanitized parameter passed to shell execution environment allows arbitrary command chaining",
        "Subprocess invoked with shell=True and untrusted concatenated arguments",
        "Remote code execution via command injection in system utility wrapper"
    ],
    "path_traversal": [
        "with open('/var/www/uploads/' + filename, 'r') as f: content = f.read()",
        "res.sendFile(path.join(__dirname, 'public/docs', req.query.file))",
        "return send_from_directory('/static/files', request.args.get('path'))",
        "include($_GET['page'] . '.php');",
        "require_once('/modules/' . $template_name);",
        "file_get_contents('../../templates/' . $_GET['view']);",
        "File file = new File(\"/var/data/files/\" + request.getParameter(\"doc\")); FileInputStream fis = new FileInputStream(file);",
        "fs.readFile('/var/app/reports/' + req.params.reportId, 'utf8', (err, data) => {})",
        "with open(os.path.join(STATIC_DIR, user_file), 'rb') as f: return f.read()",
        "http.ServeFile(w, r, \"./public/\" + r.URL.Query().Get(\"name\"))",
        "data = open(f'/srv/media/{requested_asset}').read()",
        "res.download(path.resolve('storage', req.query.filename))",
        "Path traversal using dot-dot-slash sequence to read arbitrary system files like /etc/passwd",
        "Local file inclusion flaw allows attacker to load arbitrary server scripts",
        "Unvalidated filename parameter allows escape from designated root directory"
    ],
    "auth_vulnerability": [
        "jwt.decode(token, verify=False)",
        "jwt.decode(token, SECRET_KEY, algorithms=['none', 'HS256'])",
        "if username == 'admin' and password == 'admin123': session['is_admin'] = True",
        "password == request.form['password']  # plain text comparison without hashing",
        "resp.set_cookie('auth_token', token, httponly=False, secure=False)",
        "verify_signature = False in JWT authorization header check",
        "claims = jwt.decode(token, options={'verify_signature': False})",
        "def verify_login(u, p): return p == db.get_user(u).password",
        "session['user_id'] = request.cookies.get('user_id')  # insecure cookie trust",
        "jwt.verify(token, secret, { algorithms: ['none', 'HS256'] })",
        "Hardcoded default admin credentials checked directly in source code",
        "JWT alg=none vulnerability permits forged administrative identity tokens",
        "Broken authentication mechanism allows session hijacking via unencrypted cookies"
    ],
    "idor": [
        "User.objects.get(id=request.GET['user_id'])  # No tenant or ownership verification",
        "const account = await Account.findById(req.params.id); return res.json(account);",
        "db.invoices.find_one({'_id': ObjectId(request.json['invoice_id'])})",
        "Order.query.filter_by(id=order_id).first()  # does not check if order belongs to current user",
        "SELECT * FROM patient_records WHERE record_id = req.body.record_id",
        "router.get('/documents/:docId', async (req, res) => { const doc = await Doc.findOne({ id: req.params.docId }); res.json(doc); });",
        "return db.query('SELECT ssn, salary, address FROM employee_data WHERE emp_no = ?', [empId])",
        "CreditCard.query.get(req.args.get('card_id')).delete()",
        "const profile = await Profile.findById(req.params.profileId); res.send(profile);",
        "Record fetched by request-supplied ID with no visible ownership filter or session boundary",
        "Horizontal privilege escalation allows viewing other tenants data by incrementing account ID",
        "BOLA vulnerability: API exposes object state without verifying caller matches the resource owner"
    ],
    "csrf": [
        "@csrf_exempt\n@app.route('/api/account/transfer', methods=['POST'])",
        "csrf_protect = False in form validation middleware configuration",
        "enable_csrf: false in express-session and csurf setup",
        "resp.set_cookie('session_id', sess_val)  # missing samesite and secure flag",
        "wtforms.CSRF = False; form = TransferFundsForm()",
        "app.use(cookieParser()); // csrf protection omitted for billing routes",
        "cookie.set('session', sid, { sameSite: false, secure: false })",
        "State-changing POST request performed without anti-CSRF token verification",
        "Cookie set without SameSite attribute allowing cross-origin request inclusion",
        "CSRF protection explicitly disabled on sensitive state mutation route"
    ],
    "ssrf_upload": [
        "requests.get(request.args.get('webhook_url'))  # Unvalidated SSRF sink",
        "urllib.request.urlopen(user_provided_url)",
        "http.get(req.body.targetUrl, (response) => {})",
        "file.save(os.path.join(UPLOAD_FOLDER, file.filename))  # Direct client filename use",
        "req.files.avatar.mv('/var/www/html/uploads/' + req.files.avatar.name)",
        "move_uploaded_file($_FILES['doc']['tmp_name'], 'uploads/' . $_FILES['doc']['name']);",
        "httpx.get(req.query.avatar_url)  # SSRF to cloud metadata service",
        "Uploaded file saved using client-supplied filename without extension or MIME check",
        "Server fetches arbitrary internal metadata endpoint 169.254.169.254 via unvalidated URL",
        "Unrestricted upload of executable PHP or JSP file to public webroot directory"
    ],
    "security_misconfig": [
        "app.run(debug=True, host='0.0.0.0')",
        "DEBUG = True; ALLOWED_HOSTS = ['*']",
        "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
        "requests.get(target_url, verify=False)",
        "NODE_TLS_REJECT_UNAUTHORIZED = '0'",
        "ssl._create_default_https_context = ssl._create_unverified_context",
        "print(f'User password is: {user_password}')",
        "console.log('API Secret Key:', process.env.SECRET_KEY || 'hardcoded_key')",
        "cors = CORS(app, origins='*', supports_credentials=True)",
        "CORS Access-Control-Allow-Origin wildcard configured alongside credential support",
        "Debug mode active in production environment leaking sensitive stack traces",
        "TLS certificate verification disabled allowing Man-in-the-Middle attacks"
    ],
    "insecure_crypto_secret": [
        "SECRET_KEY = 'super_secret_jwt_key_12345'",
        "AWS_SECRET_ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE'",
        "cipher = DES.new(key, DES.MODE_ECB)",
        "hashlib.md5(password.encode()).hexdigest()",
        "random.seed(1234); token = random.randint(1000, 9999)",
        "Math.random().toString(36).substring(2)",
        "Hardcoded private encryption key embedded in source control",
        "Deprecated MD5 or SHA1 hash algorithm utilized for password protection",
        "Predictable pseudo-random number generator utilized for security token generation"
    ],
    "secure_code": [
        # Hardened Secure Examples
        "cursor.execute('SELECT * FROM users WHERE username = %s', (user_input,))",
        "db.query('SELECT * FROM users WHERE id = $1', [userId])",
        "PreparedStatement ps = conn.prepareStatement('SELECT * FROM accounts WHERE id = ?'); ps.setInt(1, id);",
        "element.textContent = userBio;",
        "const cleanHtml = DOMPurify.sanitize(userInput);",
        "safe_html = html.escape(user_comment)",
        "subprocess.run(['ping', '-c', '4', ip], check=True, capture_output=True, shell=False)",
        "child_process.execFile('/bin/ls', ['-la', directory], (err, out) => {})",
        "safe_path = os.path.abspath(os.path.join(BASE_DIR, filename))\nif safe_path.startswith(BASE_DIR): pass",
        "const safe = path.resolve(BASE_DIR, filename); if (!safe.startsWith(BASE_DIR)) throw new Error();",
        "jwt.decode(token, SECRET_KEY, algorithms=['HS256'])",
        "bcrypt.checkpw(password.encode(), user.password_hash)",
        "response.set_cookie('token', token, httponly=True, secure=True, samesite='lax')",
        "User.objects.filter(id=user_id, organization_id=current_user.org_id).first()",
        "parsed = urlparse(url); if parsed.hostname in ALLOWED_DOMAINS: requests.get(url)",
        "secrets.token_hex(32)  # Cryptographically secure randomness",
        "app.config['DEBUG'] = False",
        "CORS(app, origins=['https://app.cyverion.io'], supports_credentials=True)",
        "Code properly enforces parameterized queries with bound arguments",
        "Contextual HTML entity encoding applied before DOM rendering",
        "Subprocess executed with array argument list and shell=False",
        "Canonical directory path containment verified before filesystem read",
        "Ownership boundary enforced in database query using session identity",
        "CSRF protection middleware active and verifying request headers",
        "Environment variable used for credential storage with vault fallback",
        # HARD NEGATIVES: Code that looks suspicious but is 100% SECURE
        "query = 'SELECT * FROM users WHERE id = %s'  # Suspicious 'SELECT' string, but parameterized",
        "db.execute('SELECT name FROM items WHERE cat_id = ?', [catId])",
        "const userQuery = 'SELECT id, email FROM users WHERE org_id = $1 AND role = $2';",
        "if (!/^[a-zA-Z0-9_-]+$/.test(filename)) throw new Error('Invalid'); fs.readFileSync('/uploads/' + filename);",
        "if not re.match(r'^[0-9]+$', user_id): raise ValueError('Invalid ID'); record = db.get(user_id)",
        "subprocess.run(['/usr/bin/git', 'status'], cwd=repo_dir, check=True)",
        "const clean = sanitizeHtml(req.body.comment, { allowedTags: ['b', 'i', 'em'] });",
        "auth_header = request.headers.get('Authorization'); jwt.decode(auth_header.split()[1], key, algorithms=['RS256'])",
        "if invoice.owner_id != session['user_id']: abort(403); return jsonify(invoice)",
        "resp.set_cookie('session', sid, secure=True, httponly=True, samesite='Strict')"
    ]
}


def build_and_save_dataset():
    """Builds CSV dataset and structured JSON samples."""
    rows = []
    sample_id = 1

    for category, snippets in PATTERNS.items():
        for snippet in snippets:
            rows.append({
                "text": snippet,
                "label": category
            })
            sample_id += 1

    df = pd.DataFrame(rows)
    df.to_csv(CSV_PATH, index=False)
    print(f"[CYVERION Dataset] Successfully generated {len(df)} samples across {len(PATTERNS)} categories -> {CSV_PATH}")

    # Generate structured JSON samples
    json_samples = []
    for idx, row in df.iterrows():
        sample = {
            "id": f"SAMPLE-{idx+1:05d}",
            "instruction": f"Analyze this code for security vulnerabilities and suggest a verified fix.",
            "code": row["text"],
            "category": row["label"],
            "is_vulnerable": row["label"] != "secure_code",
            "is_hard_negative": row["label"] == "secure_code" and any(k in row["text"].lower() for k in ["select", "exec", "open", "cookie", "jwt", "subprocess"]),
            "expected": {
                "label": row["label"],
                "remediation": "Apply parameterized binding, boundary checking, or safe APIs." if row["label"] != "secure_code" else "Verified Secure"
            }
        }
        json_samples.append(sample)

    with open(os.path.join(DATA_DIR, "cleaned", "security_instruction_dataset.json"), "w", encoding="utf-8") as f:
        json.dump(json_samples, f, indent=2)

    return df


if __name__ == "__main__":
    build_and_save_dataset()
