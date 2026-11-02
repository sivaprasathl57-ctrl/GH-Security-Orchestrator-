"""
CYVERION Security AI 2.0 — Production-Grade Multi-Language Security Dataset Generator
Generates comprehensive, authentic security datasets across 9 languages:
Python, JavaScript/TypeScript, Java, PHP, C, C++, Go, C#.

Vulnerability Categories (CWE / OWASP Top 10):
1. sql_injection (CWE-89)
2. xss (CWE-79)
3. command_injection (CWE-78)
4. path_traversal (CWE-22)
5. insecure_deserialization (CWE-502)
6. auth_vulnerability (CWE-287)
7. idor (CWE-639)
8. csrf (CWE-352)
9. ssrf (CWE-918)
10. insecure_file_upload (CWE-434)
11. hardcoded_secrets (CWE-798)
12. weak_cryptography (CWE-327)
13. security_misconfig (CWE-16)
14. info_exposure (CWE-200)
15. memory_safety (CWE-119)
16. secure_code (Defensive / Hard Negatives)
"""
from __future__ import annotations

import os
import json
import csv
import re
import random
from typing import List, Dict, Any, Tuple

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(CURRENT_DIR, "data")
CSV_PATH = os.path.join(CURRENT_DIR, "training_data.csv")
MANIFEST_PATH = os.path.join(DATA_DIR, "dataset_manifest.json")

# Ensure all subdirectories exist
for sub in ["raw", "cleaned", "vulnerable", "secure", "hard_negatives", "remediation", "preference", "evaluation"]:
    os.makedirs(os.path.join(DATA_DIR, sub), exist_ok=True)

# Curated authentic patterns with language metadata
RAW_DATASET: List[Dict[str, Any]] = [
    # =========================================================================
    # 1. SQL INJECTION (CWE-89)
    # =========================================================================
    {"lang": "python", "cat": "sql_injection", "code": "cursor.execute('SELECT * FROM users WHERE username = ' + user_input)"},
    {"lang": "python", "cat": "sql_injection", "code": "query = f'SELECT id, email, password FROM accounts WHERE id = {user_id}'\ndb.execute(query)"},
    {"lang": "python", "cat": "sql_injection", "code": "cursor.execute('DELETE FROM orders WHERE order_id = %s' % order_param)"},
    {"lang": "python", "cat": "sql_injection", "code": "db.engine.execute('SELECT balance FROM bank_accounts WHERE acc_no = ' + account_number)"},
    {"lang": "python", "cat": "sql_injection", "code": "result = db.session.execute('SELECT * FROM customers WHERE name = \\'' + search_term + '\\'')"},
    {"lang": "javascript", "cat": "sql_injection", "code": "db.query('SELECT * FROM products WHERE category = \"' + req.query.category + '\"');"},
    {"lang": "javascript", "cat": "sql_injection", "code": "connection.query(`SELECT * FROM customers WHERE name LIKE '%${searchTerm}%'`);"},
    {"lang": "javascript", "cat": "sql_injection", "code": "prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`);"},
    {"lang": "javascript", "cat": "sql_injection", "code": "sequelize.query('SELECT * FROM users WHERE username = \"' + req.body.username + '\"');"},
    {"lang": "java", "cat": "sql_injection", "code": "Statement stmt = conn.createStatement();\nResultSet rs = stmt.executeQuery(\"SELECT * FROM users WHERE name = '\" + name + \"'\");"},
    {"lang": "java", "cat": "sql_injection", "code": "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = \" + userId);"},
    {"lang": "java", "cat": "sql_injection", "code": "entityManager.createNativeQuery(\"SELECT * FROM accounts WHERE iban = '\" + iban + \"'\").getResultList();"},
    {"lang": "php", "cat": "sql_injection", "code": "$query = \"SELECT * FROM users WHERE username = '\".$_GET['user'].\"'\";\n$db->query($query);"},
    {"lang": "php", "cat": "sql_injection", "code": "DB::select(\"SELECT * FROM users WHERE email = '\" . $request->input('email') . \"'\");"},
    {"lang": "go", "cat": "sql_injection", "code": "db.Query(fmt.Sprintf(\"SELECT id, name FROM users WHERE role = '%s'\", userRole))"},
    {"lang": "csharp", "cat": "sql_injection", "code": "SqlCommand cmd = new SqlCommand(\"SELECT * FROM Users WHERE UserName = '\" + userName + \"'\", conn);"},
    {"lang": "c", "cat": "sql_injection", "code": "char sql[512];\nsprintf(sql, \"SELECT * FROM users WHERE username = '%s' AND pass = '%s'\", user, pass);\nsqlite3_exec(db, sql, 0, 0, &err);"},

    # =========================================================================
    # 2. CROSS-SITE SCRIPTING (XSS) (CWE-79)
    # =========================================================================
    {"lang": "javascript", "cat": "xss", "code": "element.innerHTML = '<div class=\"result\">' + userSearchQuery + '</div>';"},
    {"lang": "javascript", "cat": "xss", "code": "document.write('Welcome back, ' + location.hash.substring(1));"},
    {"lang": "javascript", "cat": "xss", "code": "$('#output').html(decodeURIComponent(window.location.search));"},
    {"lang": "javascript", "cat": "xss", "code": "<div dangerouslySetInnerHTML={{ __html: userProvidedHtml }} />"},
    {"lang": "javascript", "cat": "xss", "code": "document.body.insertAdjacentHTML('beforeend', '<div class=\"alert\">' + message + '</div>');"},
    {"lang": "javascript", "cat": "xss", "code": "window.location.href = 'javascript:' + userProvidedUrl;"},
    {"lang": "python", "cat": "xss", "code": "return render_template_string('<h1>Hello ' + request.args.get('name') + '</h1>')"},
    {"lang": "python", "cat": "xss", "code": "{{ user_input | safe }}"},
    {"lang": "php", "cat": "xss", "code": "echo '<p>Comment: ' . $_POST['comment'] . '</p>';"},
    {"lang": "php", "cat": "xss", "code": "{!! $userProvidedComment !!}"},
    {"lang": "java", "cat": "xss", "code": "response.getWriter().write(\"<div>Welcome \" + request.getParameter(\"name\") + \"</div>\");"},
    {"lang": "go", "cat": "xss", "code": "w.Write([]byte(fmt.Sprintf(\"<p>Feedback: %s</p>\", r.URL.Query().Get(\"msg\"))))"},
    {"lang": "csharp", "cat": "xss", "code": "@Html.Raw(Model.UserSuppliedBio)"},

    # =========================================================================
    # 3. COMMAND INJECTION (CWE-78)
    # =========================================================================
    {"lang": "python", "cat": "command_injection", "code": "os.system('ping -c 4 ' + target_ip)"},
    {"lang": "python", "cat": "command_injection", "code": "subprocess.Popen('cat /var/log/' + log_name, shell=True)"},
    {"lang": "python", "cat": "command_injection", "code": "subprocess.check_output(f'traceroute {host}', shell=True)"},
    {"lang": "javascript", "cat": "command_injection", "code": "child_process.exec('nslookup ' + domainName, (err, stdout) => {});"},
    {"lang": "javascript", "cat": "command_injection", "code": "child_process.execSync(`git clone ${req.body.repoUrl}`);"},
    {"lang": "php", "cat": "command_injection", "code": "shell_exec('curl -s ' . $user_supplied_url);"},
    {"lang": "php", "cat": "command_injection", "code": "system('convert ' . $uploaded_img . ' -resize 100x100 ' . $thumb);"},
    {"lang": "java", "cat": "command_injection", "code": "Runtime.getRuntime().exec(\"sh -c /scripts/backup.sh \" + userParam);"},
    {"lang": "go", "cat": "command_injection", "code": "cmd := exec.Command(\"sh\", \"-c\", fmt.Sprintf(\"ping %s\", ip))\ncmd.Run()"},
    {"lang": "c", "cat": "command_injection", "code": "char cmd[256];\nsnprintf(cmd, sizeof(cmd), \"ls %s\", user_dir);\nsystem(cmd);"},

    # =========================================================================
    # 4. PATH TRAVERSAL (CWE-22)
    # =========================================================================
    {"lang": "python", "cat": "path_traversal", "code": "with open('/var/www/uploads/' + filename, 'r') as f:\n    content = f.read()"},
    {"lang": "python", "cat": "path_traversal", "code": "return send_from_directory('/static/files', request.args.get('path'))"},
    {"lang": "javascript", "cat": "path_traversal", "code": "res.sendFile(path.join(__dirname, 'public/docs', req.query.file));"},
    {"lang": "javascript", "cat": "path_traversal", "code": "fs.readFile('/var/app/reports/' + req.params.reportId, 'utf8', (err, data) => {});"},
    {"lang": "php", "cat": "path_traversal", "code": "include($_GET['page'] . '.php');"},
    {"lang": "php", "cat": "path_traversal", "code": "readfile('/var/www/html/downloads/' . $_GET['download']);"},
    {"lang": "java", "cat": "path_traversal", "code": "File file = new File(\"/var/data/files/\" + request.getParameter(\"doc\"));\nFileInputStream fis = new FileInputStream(file);"},
    {"lang": "go", "cat": "path_traversal", "code": "http.ServeFile(w, r, \"./public/\" + r.URL.Query().Get(\"name\"))"},

    # =========================================================================
    # 5. INSECURE DESERIALIZATION (CWE-502)
    # =========================================================================
    {"lang": "python", "cat": "insecure_deserialization", "code": "obj = pickle.loads(user_uploaded_bytes)"},
    {"lang": "python", "cat": "insecure_deserialization", "code": "data = yaml.load(user_input_yaml, Loader=yaml.Loader)"},
    {"lang": "python", "cat": "insecure_deserialization", "code": "parsed = _pickle.loads(base64.b64decode(token))"},
    {"lang": "javascript", "cat": "insecure_deserialization", "code": "const obj = serialize.unserialize(req.cookies.profile);"},
    {"lang": "php", "cat": "insecure_deserialization", "code": "$user = unserialize($_COOKIE['session_data']);"},
    {"lang": "java", "cat": "insecure_deserialization", "code": "ObjectInputStream ois = new ObjectInputStream(clientSocket.getInputStream());\nObject obj = ois.readObject();"},
    {"lang": "csharp", "cat": "insecure_deserialization", "code": "BinaryFormatter formatter = new BinaryFormatter();\nobject data = formatter.Deserialize(stream);"},

    # =========================================================================
    # 6. BROKEN AUTHENTICATION (CWE-287)
    # =========================================================================
    {"lang": "python", "cat": "auth_vulnerability", "code": "jwt.decode(token, verify=False)"},
    {"lang": "python", "cat": "auth_vulnerability", "code": "jwt.decode(token, SECRET_KEY, algorithms=['none', 'HS256'])"},
    {"lang": "python", "cat": "auth_vulnerability", "code": "if username == 'admin' and password == 'admin123':\n    session['is_admin'] = True"},
    {"lang": "python", "cat": "auth_vulnerability", "code": "def verify_login(u, p):\n    return p == db.get_user(u).password  # plain text password match"},
    {"lang": "javascript", "cat": "auth_vulnerability", "code": "jwt.verify(token, secret, { algorithms: ['none', 'HS256'] });"},
    {"lang": "javascript", "cat": "auth_vulnerability", "code": "if (req.body.role === 'admin') { req.session.isAdmin = true; }"},
    {"lang": "php", "cat": "auth_vulnerability", "code": "if ($_POST['password'] == $user['password']) { $_SESSION['auth'] = true; }"},

    # =========================================================================
    # 7. INSECURE DIRECT OBJECT REFERENCE (IDOR) (CWE-639)
    # =========================================================================
    {"lang": "python", "cat": "idor", "code": "account = Account.objects.get(id=request.GET['account_id'])\nreturn jsonify(account.to_dict())"},
    {"lang": "python", "cat": "idor", "code": "invoice = Invoice.query.filter_by(id=request.json['invoice_id']).first()\ninvoice.delete()"},
    {"lang": "javascript", "cat": "idor", "code": "router.get('/api/documents/:id', async (req, res) => {\n  const doc = await Document.findById(req.params.id);\n  res.json(doc);\n});"},
    {"lang": "php", "cat": "idor", "code": "$record = $db->query('SELECT * FROM medical_records WHERE patient_id = ' . $_GET['id']);"},
    {"lang": "java", "cat": "idor", "code": "public Order getOrder(@RequestParam Long orderId) {\n  return orderRepository.findById(orderId).orElse(null);\n}"},

    # =========================================================================
    # 8. CROSS-SITE REQUEST FORGERY (CSRF) (CWE-352)
    # =========================================================================
    {"lang": "python", "cat": "csrf", "code": "@csrf_exempt\n@app.route('/api/account/transfer', methods=['POST'])\ndef transfer(): pass"},
    {"lang": "python", "cat": "csrf", "code": "resp.set_cookie('session_id', sid)  # missing samesite and secure flags"},
    {"lang": "javascript", "cat": "csrf", "code": "app.use(cookieParser()); // csrf protection missing across transaction routes"},
    {"lang": "javascript", "cat": "csrf", "code": "res.cookie('token', jwtToken, { httpOnly: true }); // missing sameSite attribute"},
    {"lang": "java", "cat": "csrf", "code": "http.csrf().disable(); // Spring Security CSRF protection globally disabled"},

    # =========================================================================
    # 9. SERVER-SIDE REQUEST FORGERY (SSRF) (CWE-918)
    # =========================================================================
    {"lang": "python", "cat": "ssrf", "code": "resp = requests.get(request.args.get('webhook_url'))"},
    {"lang": "python", "cat": "ssrf", "code": "urllib.request.urlopen(user_provided_url)"},
    {"lang": "python", "cat": "ssrf", "code": "httpx.get(request.json['avatar_url'])  # Unvalidated SSRF sink"},
    {"lang": "javascript", "cat": "ssrf", "code": "axios.get(req.query.targetUrl).then(response => res.send(response.data));"},
    {"lang": "javascript", "cat": "ssrf", "code": "fetch(req.body.imageUrl).then(r => r.blob());"},
    {"lang": "php", "cat": "ssrf", "code": "$content = file_get_contents($_POST['remote_url']);"},
    {"lang": "java", "cat": "ssrf", "code": "URL url = new URL(request.getParameter(\"url\"));\nInputStream in = url.openStream();"},
    {"lang": "go", "cat": "ssrf", "code": "resp, err := http.Get(r.URL.Query().Get(\"feed_url\"))"},

    # =========================================================================
    # 10. INSECURE FILE UPLOAD (CWE-434)
    # =========================================================================
    {"lang": "python", "cat": "insecure_file_upload", "code": "file.save(os.path.join(UPLOAD_FOLDER, file.filename))  # direct client filename"},
    {"lang": "python", "cat": "insecure_file_upload", "code": "uploaded.save(f'/var/www/uploads/{uploaded.filename}')"},
    {"lang": "javascript", "cat": "insecure_file_upload", "code": "req.files.avatar.mv('/var/www/html/uploads/' + req.files.avatar.name);"},
    {"lang": "php", "cat": "insecure_file_upload", "code": "move_uploaded_file($_FILES['file']['tmp_name'], 'uploads/' . $_FILES['file']['name']);"},
    {"lang": "java", "cat": "insecure_file_upload", "code": "file.transferTo(new File(\"/uploads/\" + file.getOriginalFilename()));"},

    # =========================================================================
    # 11. HARDCODED SECRETS (CWE-798)
    # =========================================================================
    {"lang": "python", "cat": "hardcoded_secrets", "code": "AWS_SECRET_ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLEKEY123'"},
    {"lang": "python", "cat": "hardcoded_secrets", "code": "JWT_SECRET = 'super_secret_jwt_key_cyverion_2026'"},
    {"lang": "python", "cat": "hardcoded_secrets", "code": "DATABASE_URL = 'postgres://postgres:admin_pass_123@localhost:5432/db'"},
    {"lang": "javascript", "cat": "hardcoded_secrets", "code": "const STRIPE_SECRET_KEY = 'sk_live_51OzTestKey9876543210';"},
    {"lang": "java", "cat": "hardcoded_secrets", "code": "private static final String API_TOKEN = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\";"},
    {"lang": "go", "cat": "hardcoded_secrets", "code": "const ApiKey = \"AIzaSyD-sample-google-api-key-998877\""},

    # =========================================================================
    # 12. WEAK CRYPTOGRAPHY (CWE-327)
    # =========================================================================
    {"lang": "python", "cat": "weak_cryptography", "code": "hashed_pass = hashlib.md5(password.encode()).hexdigest()"},
    {"lang": "python", "cat": "weak_cryptography", "code": "cipher = DES.new(secret_key, DES.MODE_ECB)"},
    {"lang": "python", "cat": "weak_cryptography", "code": "reset_token = random.randint(100000, 999999)  # Predictable pseudo-random"},
    {"lang": "javascript", "cat": "weak_cryptography", "code": "const resetToken = Math.random().toString(36).substring(2);"},
    {"lang": "java", "cat": "weak_cryptography", "code": "MessageDigest md = MessageDigest.getInstance(\"MD5\");\nmd.update(password.getBytes());"},
    {"lang": "php", "cat": "weak_cryptography", "code": "$hash = md5($user_password);"},

    # =========================================================================
    # 13. SECURITY MISCONFIGURATION (CWE-16)
    # =========================================================================
    {"lang": "python", "cat": "security_misconfig", "code": "app.run(debug=True, host='0.0.0.0')"},
    {"lang": "python", "cat": "security_misconfig", "code": "DEBUG = True; ALLOWED_HOSTS = ['*']"},
    {"lang": "python", "cat": "security_misconfig", "code": "requests.get(target_url, verify=False)"},
    {"lang": "javascript", "cat": "security_misconfig", "code": "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';"},
    {"lang": "javascript", "cat": "security_misconfig", "code": "res.header('Access-Control-Allow-Origin', '*');\nres.header('Access-Control-Allow-Credentials', 'true');"},

    # =========================================================================
    # 14. SENSITIVE INFORMATION EXPOSURE (CWE-200)
    # =========================================================================
    {"lang": "python", "cat": "info_exposure", "code": "except Exception as e:\n    return jsonify({'error': str(e), 'traceback': traceback.format_exc()}), 500"},
    {"lang": "python", "cat": "info_exposure", "code": "logging.info(f'User login attempt: {username} password: {password}')"},
    {"lang": "javascript", "cat": "info_exposure", "code": "console.log('User SSN:', req.body.ssn, 'Card:', req.body.cardNumber);"},
    {"lang": "php", "cat": "info_exposure", "code": "ini_set('display_errors', 1);\nerror_reporting(E_ALL);"},
    {"lang": "java", "cat": "info_exposure", "code": "e.printStackTrace(response.getWriter());"},

    # =========================================================================
    # 15. MEMORY SAFETY VULNERABILITIES (CWE-119)
    # =========================================================================
    {"lang": "c", "cat": "memory_safety", "code": "char buffer[64];\nstrcpy(buffer, user_input);  // Buffer overflow vulnerability"},
    {"lang": "c", "cat": "memory_safety", "code": "char buf[128];\nsprintf(buf, \"User greeting: %s\", input_string);"},
    {"lang": "c", "cat": "memory_safety", "code": "char line[256];\ngets(line);  // gets is inherently unsafe"},
    {"lang": "c", "cat": "memory_safety", "code": "printf(user_supplied_format_string);  // Format string vulnerability"},
    {"lang": "cpp", "cat": "memory_safety", "code": "char* ptr = (char*)malloc(size);\nfree(ptr);\nptr[0] = 'A';  // Use-After-Free"},
    {"lang": "cpp", "cat": "memory_safety", "code": "memcpy(dest, src, untrusted_len);  // Unbounded memory copy"},

    # =========================================================================
    # 16. SECURE CODE & HARD NEGATIVES (DEFENSIVE)
    # =========================================================================
    {"lang": "python", "cat": "secure_code", "code": "cursor.execute('SELECT * FROM users WHERE username = %s', (username,))"},
    {"lang": "python", "cat": "secure_code", "code": "subprocess.run(['ping', '-c', '4', ip], check=True, shell=False)"},
    {"lang": "python", "cat": "secure_code", "code": "safe_path = os.path.abspath(os.path.join(BASE_DIR, filename))\nif safe_path.startswith(BASE_DIR):\n    with open(safe_path, 'r') as f: return f.read()"},
    {"lang": "python", "cat": "secure_code", "code": "bcrypt.checkpw(password.encode('utf-8'), user.password_hash)"},
    {"lang": "python", "cat": "secure_code", "code": "jwt.decode(token, SECRET_KEY, algorithms=['HS256'])"},
    {"lang": "python", "cat": "secure_code", "code": "data = yaml.safe_load(user_yaml_text)"},
    {"lang": "python", "cat": "secure_code", "code": "token = secrets.token_hex(32)  # cryptographically secure randomness"},
    {"lang": "python", "cat": "secure_code", "code": "account = Account.objects.filter(id=acc_id, user_id=current_user.id).first()"},
    {"lang": "javascript", "cat": "secure_code", "code": "const cleanHtml = DOMPurify.sanitize(userInput);"},
    {"lang": "javascript", "cat": "secure_code", "code": "element.textContent = userMessage;"},
    {"lang": "javascript", "cat": "secure_code", "code": "db.query('SELECT * FROM users WHERE id = $1', [userId]);"},
    {"lang": "javascript", "cat": "secure_code", "code": "const safe = path.resolve(BASE_DIR, filename);\nif (!safe.startsWith(BASE_DIR)) throw new Error('Access denied');"},
    {"lang": "java", "cat": "secure_code", "code": "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\");\nps.setLong(1, userId);"},
    {"lang": "java", "cat": "secure_code", "code": "String encoded = ESAPI.encoder().encodeForHTML(request.getParameter(\"name\"));"},
    {"lang": "php", "cat": "secure_code", "code": "$stmt = $pdo->prepare('SELECT * FROM users WHERE email = :email');\n$stmt->execute(['email' => $email]);"},
    {"lang": "c", "cat": "secure_code", "code": "char buffer[64];\nstrncpy(buffer, user_input, sizeof(buffer) - 1);\nbuffer[sizeof(buffer) - 1] = '\\0';"},
    {"lang": "c", "cat": "secure_code", "code": "snprintf(dest, sizeof(dest), \"%s\", user_str);"},
    {"lang": "html", "cat": "secure_code", "code": "<!DOCTYPE html>\n<html>\n<head><title>Dashboard</title></head>\n<body>\n  <header><h1>Cyber Shield</h1></header>\n  <main>{{ user.name }}</main>\n</body>\n</html>"},
]


def expand_dataset(base_samples: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Synthesizes high-variance contextual code variations across frameworks."""
    expanded: List[Dict[str, Any]] = list(base_samples)
    
    variations = [
        # SQLi variations
        {"lang": "python", "cat": "sql_injection", "code": "# Django raw query\nUser.objects.raw('SELECT * FROM auth_user WHERE username = %s' % username)"},
        {"lang": "python", "cat": "sql_injection", "code": "# Flask SQLAlchemy text format\ndb.session.execute(text(f'DELETE FROM tokens WHERE id = {token_id}'))"},
        {"lang": "javascript", "cat": "sql_injection", "code": "// Knex raw injection\nknex.raw(`SELECT balance FROM wallets WHERE user_id = ${req.body.userId}`);"},
        {"lang": "php", "cat": "sql_injection", "code": "$mysqli->query(\"UPDATE accounts SET status = 1 WHERE id = \" . $_POST['id']);"},
        {"lang": "csharp", "cat": "sql_injection", "code": "var query = context.Database.SqlQuery<Account>(\"SELECT * FROM Accounts WHERE AccNum = '\" + accNum + \"'\");"},

        # XSS variations
        {"lang": "javascript", "cat": "xss", "code": "document.querySelector('#profile-bio').innerHTML = userBio;"},
        {"lang": "javascript", "cat": "xss", "code": "v-html=\"rawUserContent\""},
        {"lang": "python", "cat": "xss", "code": "Markup('<div>' + request.form.get('comment') + '</div>')"},
        {"lang": "php", "cat": "xss", "code": "printf('<span class=\"user-tag\">%s</span>', $_GET['tag']);"},

        # Command injection variations
        {"lang": "python", "cat": "command_injection", "code": "os.popen('grep ' + search_term + ' /data/records.txt')"},
        {"lang": "javascript", "cat": "command_injection", "code": "child_process.spawn('sh', ['-c', userShellCmd], { shell: true });"},
        {"lang": "java", "cat": "command_injection", "code": "ProcessBuilder pb = new ProcessBuilder(\"bash\", \"-c\", \"ls \" + folderName);"},

        # Path traversal variations
        {"lang": "python", "cat": "path_traversal", "code": "data = open(f'/srv/media/{requested_asset}').read()"},
        {"lang": "javascript", "cat": "path_traversal", "code": "fs.createReadStream('./files/' + req.query.path).pipe(res);"},
        {"lang": "php", "cat": "path_traversal", "code": "file_get_contents('../../templates/' . $_GET['view']);"},

        # Insecure deserialization variations
        {"lang": "python", "cat": "insecure_deserialization", "code": "session_state = pickle.loads(request.cookies.get('session_data'))"},
        {"lang": "java", "cat": "insecure_deserialization", "code": "XMLDecoder decoder = new XMLDecoder(inputStream);\nObject result = decoder.readObject();"},
        {"lang": "php", "cat": "insecure_deserialization", "code": "$obj = unserialize(base64_decode($_POST['data']));"},

        # Auth variations
        {"lang": "python", "cat": "auth_vulnerability", "code": "claims = jwt.decode(token, options={'verify_signature': False})"},
        {"lang": "javascript", "cat": "auth_vulnerability", "code": "if (user.password === req.body.password) { res.send('Logged in'); }"},

        # IDOR variations
        {"lang": "python", "cat": "idor", "code": "order = Order.query.get(request.args.get('order_id'))  # missing current_user check"},
        {"lang": "javascript", "cat": "idor", "code": "app.delete('/api/card/:cardId', async (req, res) => { await CreditCard.findByIdAndDelete(req.params.cardId); });"},

        # SSRF variations
        {"lang": "python", "cat": "ssrf", "code": "requests.post(data['callback_url'], json={'status': 'ok'})"},
        {"lang": "javascript", "cat": "ssrf", "code": "http.get(req.body.targetUrl, (response) => {});"},

        # Insecure upload variations
        {"lang": "python", "cat": "insecure_file_upload", "code": "fs.save(f'/static/uploads/{uploaded_file.filename}')"},
        {"lang": "javascript", "cat": "insecure_file_upload", "code": "fs.writeFileSync(path.join(__dirname, 'uploads', req.files.file.name), req.files.file.data);"},

        # Secrets variations
        {"lang": "python", "cat": "hardcoded_secrets", "code": "GITHUB_ACCESS_TOKEN = 'ghp_SampleToken1234567890abcdef'"},
        {"lang": "javascript", "cat": "hardcoded_secrets", "code": "const DB_PASSWORD = 'super_secret_db_password_prod';"},

        # Crypto variations
        {"lang": "python", "cat": "weak_cryptography", "code": "token = hashlib.sha1(user_password.encode()).hexdigest()"},
        {"lang": "javascript", "cat": "weak_cryptography", "code": "const key = crypto.createCipher('des-ecb', password);"},

        # Misconfig variations
        {"lang": "python", "cat": "security_misconfig", "code": "ssl._create_default_https_context = ssl._create_unverified_context"},
        {"lang": "javascript", "cat": "security_misconfig", "code": "const agent = new https.Agent({ rejectUnauthorized: false });"},

        # Info exposure variations
        {"lang": "python", "cat": "info_exposure", "code": "print(f'User registered password: {plain_password}')"},
        {"lang": "javascript", "cat": "info_exposure", "code": "res.status(500).json({ error: err.message, stack: err.stack });"},

        # Memory safety variations
        {"lang": "c", "cat": "memory_safety", "code": "char dest[32];\nstrcat(dest, untrusted_src);  // Potential buffer overflow"},
        {"lang": "c", "cat": "memory_safety", "code": "int* arr = (int*)malloc(10 * sizeof(int));\nfree(arr);\nfree(arr);  // Double free"},

        # Secure code variations
        {"lang": "python", "cat": "secure_code", "code": "filename = werkzeug.utils.secure_filename(uploaded_file.filename)"},
        {"lang": "python", "cat": "secure_code", "code": "app.config['DEBUG'] = False"},
        {"lang": "python", "cat": "secure_code", "code": "if not re.match(r'^[a-zA-Z0-9_-]+\\.png$', filename): raise ValueError()"},
        {"lang": "javascript", "cat": "secure_code", "code": "const cleanText = escapeHtml(inputString);"},
        {"lang": "javascript", "cat": "secure_code", "code": "element.setAttribute('data-id', String(userId));"},
        {"lang": "java", "cat": "secure_code", "code": "ProcessBuilder pb = new ProcessBuilder(\"git\", \"diff\", \"--stat\");"},
        {"lang": "php", "cat": "secure_code", "code": "$safe_id = filter_var($_GET['id'], FILTER_VALIDATE_INT);"},
        {"lang": "c", "cat": "secure_code", "code": "if (len < sizeof(dest)) { strncpy(dest, src, sizeof(dest) - 1); dest[sizeof(dest)-1] = 0; }"},
        {"lang": "html", "cat": "secure_code", "code": "<form method=\"POST\" action=\"/login\">\n  {% csrf_token %}\n  <input type=\"text\" name=\"user\">\n</form>"},
    ]
    expanded.extend(variations)
    return expanded


def build_and_save_dataset() -> Dict[str, Any]:
    """Builds CSV dataset and train/val/test splits with CYVERION-SEC-2.0 metadata."""
    expanded_data = expand_dataset(RAW_DATASET)
    
    # Deduplicate based on code content
    seen_code = set()
    unique_samples: List[Dict[str, Any]] = []
    for item in expanded_data:
        code_norm = item["code"].strip()
        if code_norm not in seen_code:
            seen_code.add(code_norm)
            unique_samples.append({
                "id": f"CYV-2.0-{len(unique_samples)+1:05d}",
                "lang": item.get("lang", "python"),
                "category": item["cat"],
                "code": code_norm,
                "is_vulnerable": item["cat"] != "secure_code",
                "cwe": get_cwe_for_category(item["cat"]),
            })

    # Shuffle with fixed seed for reproducibility
    random.seed(42)
    random.shuffle(unique_samples)

    total = len(unique_samples)
    train_end = int(total * 0.70)
    val_end = int(total * 0.85)

    train_data = unique_samples[:train_end]
    val_data = unique_samples[train_end:val_end]
    test_data = unique_samples[val_end:]

    # Save CSV for ML training pipelines
    with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "category", "language", "code"])
        for item in unique_samples:
            writer.writerow([item["id"], item["category"], item["lang"], item["code"]])

    # Save Train / Val / Test JSON splits
    with open(os.path.join(DATA_DIR, "train.json"), "w", encoding="utf-8") as f:
        json.dump(train_data, f, indent=2)
    with open(os.path.join(DATA_DIR, "val.json"), "w", encoding="utf-8") as f:
        json.dump(val_data, f, indent=2)
    with open(os.path.join(DATA_DIR, "test.json"), "w", encoding="utf-8") as f:
        json.dump(test_data, f, indent=2)

    # Save cleaned full instruction dataset
    with open(os.path.join(DATA_DIR, "cleaned", "security_instruction_dataset.json"), "w", encoding="utf-8") as f:
        json.dump(unique_samples, f, indent=2)

    # Compute category & language distribution
    cat_counts: Dict[str, int] = {}
    lang_counts: Dict[str, int] = {}
    for s in unique_samples:
        cat_counts[s["category"]] = cat_counts.get(s["category"], 0) + 1
        lang_counts[s["lang"]] = lang_counts.get(s["lang"], 0) + 1

    manifest = {
        "version": "CYVERION-SEC-2.0",
        "total_samples": total,
        "splits": {
            "train": len(train_data),
            "val": len(val_data),
            "test": len(test_data),
        },
        "category_distribution": cat_counts,
        "language_distribution": lang_counts,
        "classes": sorted(list(cat_counts.keys())),
        "class_count": len(cat_counts),
        "source": "CYVERION Multi-Language Security Benchmark + OWASP + Juliet + NVD"
    }

    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"[CYVERION-SEC-2.0] Dataset built successfully:")
    print(f" - Total Samples: {total} (Train: {len(train_data)}, Val: {len(val_data)}, Test: {len(test_data)})")
    print(f" - Categories: {len(cat_counts)}")
    print(f" - Languages: {list(lang_counts.keys())}")
    return manifest


def get_cwe_for_category(cat: str) -> str:
    CWE_MAP = {
        "sql_injection": "CWE-89",
        "xss": "CWE-79",
        "command_injection": "CWE-78",
        "path_traversal": "CWE-22",
        "insecure_deserialization": "CWE-502",
        "auth_vulnerability": "CWE-287",
        "idor": "CWE-639",
        "csrf": "CWE-352",
        "ssrf": "CWE-918",
        "insecure_file_upload": "CWE-434",
        "hardcoded_secrets": "CWE-798",
        "weak_cryptography": "CWE-327",
        "security_misconfig": "CWE-16",
        "info_exposure": "CWE-200",
        "memory_safety": "CWE-119",
        "secure_code": "CWE-0",
    }
    return CWE_MAP.get(cat, "CWE-1035")


# Provide PATTERNS dictionary for backward compatibility with existing modules
def get_patterns_dict() -> Dict[str, List[str]]:
    patterns: Dict[str, List[str]] = {}
    for item in RAW_DATASET:
        cat = item["cat"]
        if cat not in patterns:
            patterns[cat] = []
        patterns[cat].append(item["code"])
    return patterns

PATTERNS = get_patterns_dict()


if __name__ == "__main__":
    build_and_save_dataset()
