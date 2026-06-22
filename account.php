<?php
ini_set('session.cookie_httponly', 1);
ini_set('session.use_only_cookies', 1);
ini_set('session.cookie_secure', 0);

session_start();

/* CSRF */
if (!isset($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

/* DB */
$dbname = 'lunettistar_db';
$username = 'root';
$password = '';

try {
    $pdo = new PDO(
        "mysql:host=localhost;dbname=$dbname;charset=utf8mb4",
        $username,
        $password,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
    );
} catch (PDOException $e) {
    die("System error");
}

$currentUser = null;

/* USER */
if (isset($_SESSION['user_id'])) {
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id=?");
    $stmt->execute([$_SESSION['user_id']]);
    $currentUser = $stmt->fetch(PDO::FETCH_ASSOC);
}

/* LOGIN LIMIT */
if (!isset($_SESSION['login_attempts'])) {
    $_SESSION['login_attempts'] = 0;
    $_SESSION['last_attempt'] = time();
}

if (time() - $_SESSION['last_attempt'] > 300) {
    $_SESSION['login_attempts'] = 0;
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title><?= $currentUser ? 'Account Settings' : 'Login / Register' ?></title>

<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@700;800&family=DM+Sans:wght@300;400;500;600&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">

<style>
:root{
    --gold:#C9A84C;
    --gold-light:#E8C97A;
    --gold-dim:rgba(201,168,76,0.15);
    --ink:#0E0E0F;
    --panel:#1C1C1F;
    --border:rgba(255,255,255,0.07);
    --text:#F0EDE6;
    --muted:#8A8682;
}

/* PAGE ANIMATION */
body{
    margin:0;
    font-family:'DM Sans',sans-serif;
    background:var(--ink);
    color:var(--text);
    opacity:0;
    animation:pageIn .6s ease forwards;
}

@keyframes pageIn{
    to{opacity:1;}
}

/* HEADER */
.page-header{
    display:flex;
    align-items:center;
    gap:12px;
    margin:25px;
    animation:slideDown .6s ease;
}

@keyframes slideDown{
    from{transform:translateY(-15px);opacity:0;}
    to{transform:translateY(0);opacity:1;}
}

.page-icon{
    width:48px;
    height:48px;
    border-radius:10px;
    background:var(--gold-dim);
    display:flex;
    align-items:center;
    justify-content:center;
    color:var(--gold);
}

/* =========================
   AUTH CARD (BIGGER NOW)
========================= */
.auth-container{
    max-width:520px;   /* 🔥 increased size */
    margin:50px auto;
    animation:fadeUp .6s ease;
}

@keyframes fadeUp{
    from{transform:translateY(25px);opacity:0;}
    to{transform:translateY(0);opacity:1;}
}

/* tabs */
.auth-tabs{
    display:flex;
    gap:10px;
    margin-bottom:14px;
}

.tab-btn{
    flex:1;
    padding:12px;
    border-radius:10px;
    border:1px solid var(--border);
    background:var(--panel);
    color:var(--muted);
    cursor:pointer;
    transition:.25s;
}

.tab-btn.active{
    background:var(--gold);
    color:var(--ink);
}

/* FORM CARD */
.auth-form{
    display:none;
    background:var(--panel);
    padding:28px; /* 🔥 bigger padding */
    border-radius:14px;
    border:1px solid var(--border);

    /* ✨ animation */
    animation:popIn .35s ease;
}

.auth-form.active{
    display:block;
}

@keyframes popIn{
    from{
        opacity:0;
        transform:scale(0.96);
    }
    to{
        opacity:1;
        transform:scale(1);
    }
}

/* INPUT */
/* Make sizing identical everywhere */
*{
    box-sizing:border-box;
}

/* INPUT */
input{
    display:block;
    width:100%;
    box-sizing:border-box;

    padding:12px;
    margin-top:8px;

    border-radius:10px;
    border:1px solid var(--border);

    background:#101012;
    color:var(--text);

    transition:.2s;
}

input:focus{
    border-color:var(--gold);
    transform:scale(1.01);
    outline:none;
}

/* BUTTON */
.btn{
    display:block;
    width:100%;
    box-sizing:border-box;

    padding:12px;
    margin-top:14px;

    border:none;
    border-radius:10px;

    background:var(--gold);
    color:var(--ink);

    font-weight:600;
    font-size:14px;

    cursor:pointer;
    transition:.25s;
}

.btn:hover{
    background:var(--gold-light);
    transform:translateY(-3px);
}
/* SETTINGS */
.settings-layout{
    display:grid;
    grid-template-columns:240px 1fr;
    gap:18px;
    max-width:1000px;
    margin:auto;
}

/* SIDEBAR */
.settings-sidebar{
    background:var(--panel);
    border:1px solid var(--border);
    padding:16px;
    border-radius:14px;
    animation:slideLeft .5s ease;
}

@keyframes slideLeft{
    from{transform:translateX(-20px);opacity:0;}
    to{transform:translateX(0);opacity:1;}
}

.sidebar-item{
    padding:10px;
    border-radius:8px;
    cursor:pointer;
    color:var(--muted);
    transition:.2s;
}

.sidebar-item:hover{
    background:var(--gold-dim);
    color:var(--text);
    transform:translateX(4px);
}

.sidebar-item.active{
    background:var(--gold);
    color:var(--ink);
}

/* CONTENT */
.settings-content{
    background:var(--panel);
    border:1px solid var(--border);
    padding:22px;
    border-radius:14px;
    animation:fadeUp .5s ease;
}

.settings-section{
    display:none;
}

.settings-section.active{
    display:block;
}

/* RESPONSIVE */
@media(max-width:768px){
    .auth-container{
        max-width:92%;
    }

    .settings-layout{
        grid-template-columns:1fr;
    }
}

/* ─── Footer ─── */
        footer {
            border-top: 1px solid var(--border);
            padding: 60px;
        }
        .footer-inner {
            max-width: 1240px; margin: 0 auto;
            display: grid; grid-template-columns: 2fr 1fr 1fr 1fr;
            gap: 60px;
        }
        .footer-brand-name {
            font-family: var(--serif); font-size: 20px;
            color: var(--text); margin-bottom: 14px;
            display: flex; align-items: center; gap: 8px;
        }
        .footer-brand-desc {
            font-size: 14px; font-weight: 300; color: var(--muted);
            line-height: 1.7; max-width: 280px; margin-bottom: 28px;
        }
        .footer-socials { display: flex; gap: 10px; }
        .footer-social {
            width: 36px; height: 36px; border-radius: 6px;
            border: 1px solid var(--border);
            display: flex; align-items: center; justify-content: center;
            color: var(--muted); font-size: 14px;
            text-decoration: none;
            transition: border-color 0.2s, color 0.2s;
        }
        .footer-social:hover { border-color: var(--gold); color: var(--gold); }

        .footer-col-title {
            font-size: 12px; font-weight: 500; letter-spacing: 0.1em;
            text-transform: uppercase; color: var(--text);
            margin-bottom: 20px;
        }
        .footer-links { list-style: none; display: flex; flex-direction: column; gap: 10px; }
        .footer-links a {
            font-size: 14px; color: var(--muted); text-decoration: none;
            transition: color 0.2s;
        }
        .footer-links a:hover { color: var(--text); }

        .footer-bottom {
            max-width: 1240px; margin: 48px auto 0;
            padding-top: 28px; border-top: 1px solid var(--border);
            display: flex; align-items: center; justify-content: space-between;
        }
        .footer-copy { font-size: 13px; color: var(--muted); }
        .footer-legal { display: flex; gap: 24px; }
        .footer-legal a { font-size: 13px; color: var(--muted); text-decoration: none; }
        .footer-legal a:hover { color: var(--text); }

</style>
</head>

<body>

<div class="page-header">
    <div class="page-icon"><i class="fas fa-user"></i></div>
    <h1><?= $currentUser ? 'Account Settings' : 'Account' ?></h1>
</div>

<?php if(!$currentUser): ?>

<!-- AUTH -->
<div class="auth-container">

    <div class="auth-tabs">
        <button class="tab-btn active" onclick="switchTab('login')">Login</button>
        <button class="tab-btn" onclick="switchTab('register')">Register</button>
    </div>

    <!-- LOGIN -->
    <div class="auth-form active" id="login-form">
        <h2>Welcome Back</h2>
        <input placeholder="Username or Email">
        <input type="password" placeholder="Password">
        <button class="btn">Login</button>
    </div>

    <!-- REGISTER -->
    <div class="auth-form" id="register-form">
        <h2>Create Account</h2>
        <input placeholder="Username">
        <input placeholder="Email">
        <input type="password" placeholder="Password">
        <input type="password" placeholder="Confirm Password">
        <button class="btn">Register</button>
    </div>

</div>

<?php else: ?>

<div class="settings-layout">

    <div class="settings-sidebar">
        <div class="sidebar-item active">Profile</div>
        <div class="sidebar-item">Security</div>
        <div class="sidebar-item">Resumes</div>
        <div class="sidebar-item">Delete</div>
    </div>

    <div class="settings-content">
        <h2>Account Settings</h2>
    </div>

</div>

<?php endif; ?>
<!-- ─── Footer ─── -->
<footer>
    <div class="footer-inner">
        <div>
            <div class="footer-brand-name">
                <span class="nav-logo-dot"></span> Bright CV
            </div>
            <p class="footer-brand-desc">
                Professional resume builder for modern careers. Craft a resume that opens doors.
            </p>
            <div class="footer-socials">
                <a href="#" class="footer-social"><i class="fab fa-twitter"></i></a>
                <a href="#" class="footer-social"><i class="fab fa-linkedin-in"></i></a>
                <a href="#" class="footer-social"><i class="fab fa-instagram"></i></a>
            </div>
        </div>
        <div>
            <div class="footer-col-title">Product</div>
            <ul class="footer-links">
                <li><a href="#">Templates</a></li>
                <li><a href="#">Builder</a></li>
                <li><a href="#">AI Features</a></li>
                <li><a href="#">PDF Export</a></li>
            </ul>
        </div>
        <div>
            <div class="footer-col-title">Resources</div>
            <ul class="footer-links">
                <li><a href="#">Resume Guide</a></li>
                <li><a href="#">Career Blog</a></li>
                <li><a href="#">Examples</a></li>
                <li><a href="#">FAQ</a></li>
            </ul>
        </div>
        <div>
            <div class="footer-col-title">Company</div>
            <ul class="footer-links">
                <li><a href="#">About</a></li>
                <li><a href="#">Contact</a></li>
                <li><a href="#">Privacy</a></li>
                <li><a href="#">Terms</a></li>
            </ul>
        </div>
    </div>
    <div class="footer-bottom">
        <span class="footer-copy">© 2026 Bright CV · All rights reserved</span>
        <div class="footer-legal">
            <a href="#">Privacy Policy</a>
            <a href="#">Terms of Service</a>
        </div>
    </div>
</footer>
<script>
function switchTab(tab){
    document.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));
    document.querySelectorAll('.auth-form').forEach(f=>f.classList.remove('active'));

    if(tab==='login'){
        document.querySelectorAll('.tab-btn')[0].classList.add('active');
        document.getElementById('login-form').classList.add('active');
    } else {
        document.querySelectorAll('.tab-btn')[1].classList.add('active');
        document.getElementById('register-form').classList.add('active');
    }
}
</script>

</body>
</html>