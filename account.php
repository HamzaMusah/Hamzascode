<?php
/**
 * BRIGHT CV - Account Page v3
 * Flash messages per section + PRG pattern
 */

// 1. SESSION SECURITY SETUP
if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.cookie_httponly', 1);
    ini_set('session.use_only_cookies', 1);
    ini_set('session.cookie_secure', 0); // set to 1 in production with https
    session_start();
}

/* 2. CSRF PROTECTION */
if (!isset($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

/* 3. DATABASE CONNECTION */
$dbname = 'lunettistar_db';
$username = 'root';
$password = '';

try {
    $pdo = new PDO(
        "mysql:host=localhost;dbname=$dbname;charset=utf8mb4",
        $username,
        $password,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
    );
} catch (PDOException $e) {
    die("System error");
}

/* 4. CURRENT USER TRACKING */
$currentUser = null;
$flash = $_SESSION['flash']?? null; // ['type'=>'success|error', 'msg'=>'...', 'section'=>'profile']
unset($_SESSION['flash']); // consume it once

$active_section = $_GET['tab']?? 'profile'; // which tab to open after redirect

if (isset($_SESSION['user_id']) &&!empty($_SESSION['user_id'])) {
    $stmt = $pdo->prepare("SELECT id, username, email, created_at, email_notifications, profile_visibility FROM users WHERE id=? LIMIT 1");
    $stmt->execute([$_SESSION['user_id']]);
    $currentUser = $stmt->fetch();

    if (!$currentUser) {
        session_unset();
        session_destroy();
        session_start();
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        header("Location: ".$_SERVER['PHP_SELF']);
        exit;
    }
}

/* 5. LOGIN ATTEMPT LIMITER */
if (!isset($_SESSION['login_attempts'])) {
    $_SESSION['login_attempts'] = 0;
    $_SESSION['last_attempt'] = time();
}
if (time() - $_SESSION['last_attempt'] > 300) {
    $_SESSION['login_attempts'] = 0;
}

$auth_message = ''; // only for login/register

/* 6. LOGIN FORM HANDLER */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'login') {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $auth_message = "Security error. Please refresh.";
    } else {
        $input = trim($_POST['username']);
        $pass = $_POST['password'];

        $stmt = $pdo->prepare("SELECT id, username, password_hash FROM users WHERE username=? OR email=? LIMIT 1");
        $stmt->execute([$input, $input]);
        $user = $stmt->fetch();

        if (!$user ||!password_verify($pass, $user['password_hash'])) {
            $_SESSION['login_attempts']++;
            $_SESSION['last_attempt'] = time();
            $auth_message = "Invalid username or password";
        } else {
            $_SESSION['user_id'] = $user['id'];
            header("Location: ".$_SERVER['PHP_SELF']);
            exit;
        }
    }
}

/* 7. REGISTER FORM HANDLER */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'register') {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $auth_message = "Security error. Please refresh.";
    } else {
        $uname = trim($_POST['username']);
        $email = trim($_POST['email']);
        $pass = $_POST['password'];
        $confirm = $_POST['confirm_password'];

        if (strlen($pass) < 8) {
            $auth_message = "Password must be at least 8 characters";
        } elseif ($pass!== $confirm) {
            $auth_message = "Passwords do not match";
        } else {
            $stmt = $pdo->prepare("SELECT id FROM users WHERE username=? OR email=? LIMIT 1");
            $stmt->execute([$uname, $email]);
            if ($stmt->fetch()) {
                $auth_message = "Username or email already in use";
            } else {
                $hash = password_hash($pass, PASSWORD_DEFAULT);
                $stmt = $pdo->prepare("INSERT INTO users (username, email, password_hash, profile_visibility, email_notifications) VALUES (?,?,?,?,?)");
                $stmt->execute([$uname, $email, $hash, 'private', 1]);
                $auth_message = "Account created successfully! You can now login.";
            }
        }
    }
}

/* 8. SETTINGS HANDLERS - ALL USE PRG + FLASH PER SECTION */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $currentUser) {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $_SESSION['flash'] = ['type'=>'error','msg'=>'Security error. Please refresh.','section'=>$_POST['section']?? 'profile'];
        header("Location: ".$_SERVER['PHP_SELF']."?tab=".$_POST['section']);
        exit;
    }

    $section = $_POST['section'];

    // Change Password
    if ($section === 'security') {
        $current = $_POST['current_password'];
        $new = $_POST['new_password'];
        $confirm = $_POST['confirm_new_password'];

        $stmt = $pdo->prepare("SELECT password_hash FROM users WHERE id=?");
        $stmt->execute([$currentUser['id']]);
        $row = $stmt->fetch();

        if (!password_verify($current, $row['password_hash'])) {
            $_SESSION['flash'] = ['type'=>'error','msg'=>'Current password is incorrect','section'=>'security'];
        } elseif (strlen($new) < 8) {
            $_SESSION['flash'] = ['type'=>'error','msg'=>'New password must be at least 8 characters','section'=>'security'];
        } elseif ($new!== $confirm) {
            $_SESSION['flash'] = ['type'=>'error','msg'=>'New passwords do not match','section'=>'security'];
        } else {
            $hash = password_hash($new, PASSWORD_DEFAULT);
            $pdo->prepare("UPDATE users SET password_hash=? WHERE id=?")->execute([$hash, $currentUser['id']]);
            $_SESSION['flash'] = ['type'=>'success','msg'=>'Password updated successfully','section'=>'security'];
        }
        header("Location: ".$_SERVER['PHP_SELF']."?tab=security");
        exit;
    }

    // Update Profile
    if ($section === 'profile') {
        $uname = trim($_POST['username']);
        $email = trim($_POST['email']);
        $stmt = $pdo->prepare("SELECT id FROM users WHERE (username=? OR email=?) AND id!=? LIMIT 1");
        $stmt->execute([$uname, $email, $currentUser['id']]);
        if ($stmt->fetch()) {
            $_SESSION['flash'] = ['type'=>'error','msg'=>'Username or email already taken','section'=>'profile'];
        } else {
            $pdo->prepare("UPDATE users SET username=?, email=? WHERE id=?")->execute([$uname, $email, $currentUser['id']]);
            $_SESSION['flash'] = ['type'=>'success','msg'=>'Profile updated successfully','section'=>'profile'];
        }
        header("Location: ".$_SERVER['PHP_SELF']."?tab=profile");
        exit;
    }

    // Notifications
    if ($section === 'notifications') {
        $val = isset($_POST['email_notifications'])? 1 : 0;
        $pdo->prepare("UPDATE users SET email_notifications=? WHERE id=?")->execute([$val, $currentUser['id']]);
        $_SESSION['flash'] = ['type'=>'success','msg'=>'Notification preferences saved','section'=>'notifications'];
        header("Location: ".$_SERVER['PHP_SELF']."?tab=notifications");
        exit;
    }

    // Privacy
    if ($section === 'privacy') {
        $vis = $_POST['profile_visibility'] === 'public'? 'public' : 'private';
        $pdo->prepare("UPDATE users SET profile_visibility=? WHERE id=?")->execute([$vis, $currentUser['id']]);
        $_SESSION['flash'] = ['type'=>'success','msg'=>'Privacy settings saved','section'=>'privacy'];
        header("Location: ".$_SERVER['PHP_SELF']."?tab=privacy");
        exit;
    }

    // Delete Account
    if ($section === 'danger') {
        $pass = $_POST['confirm_delete_password'];
        $stmt = $pdo->prepare("SELECT password_hash FROM users WHERE id=?");
        $stmt->execute([$currentUser['id']]);
        $row = $stmt->fetch();

        if (!password_verify($pass, $row['password_hash'])) {
            $_SESSION['flash'] = ['type'=>'error','msg'=>'Incorrect password. Account not deleted.','section'=>'danger'];
            header("Location: ".$_SERVER['PHP_SELF']."?tab=danger");
            exit;
        } else {
            $pdo->prepare("DELETE FROM users WHERE id=?")->execute([$currentUser['id']]);
            session_unset();
            session_destroy();
            header("Location: ".$_SERVER['PHP_SELF']."?deleted=1");
            exit;
        }
    }
}

/* 9. LOGOUT HANDLER */
if (isset($_GET['logout'])) {
    session_unset();
    session_destroy();
    header("Location: ".$_SERVER['PHP_SELF']);
    exit;
}

if (isset($_GET['deleted'])) {
    $auth_message = "Your account has been deleted.";
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= $currentUser? 'Account Settings' : 'Login / Register'?> | Bright CV</title>

<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@700;800&family=DM+Sans:wght@300;400;500;600&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">

<style>
:root{
    --gold:#C9A84C; --gold-light:#E8C97A; --gold-dim:rgba(201,168,76,0.15);
    --ink:#0E0E0F; --panel:#1C1C1F; --border:rgba(255,255,255,0.07);
    --text:#F0EDE6; --muted:#8A8682; --danger:#ff6b6b;
}
*{box-sizing:border-box;}
body{margin:0;font-family:'DM Sans',sans-serif;background:var(--ink);color:var(--text);opacity:0;animation:pageIn.6s ease forwards;}
@keyframes pageIn{to{opacity:1;}}

.page-header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:25px auto;max-width:1100px;padding:0 25px;animation:slideDown.6s ease;}
.page-header-left{display:flex;align-items:center;gap:12px;}
.page-icon{width:48px;height:48px;border-radius:10px;background:var(--gold-dim);display:flex;align-items:center;justify-content:center;color:var(--gold);}
.logout-btn{padding:10px 18px;border-radius:8px;border:1px solid var(--border);background:var(--panel);color:var(--muted);text-decoration:none;font-size:14px;transition:.2s;}
.logout-btn:hover{border-color:var(--gold);color:var(--gold);}

.auth-container{max-width:520px;margin:50px auto;animation:fadeUp.6s ease;}
.auth-tabs{display:flex;gap:10px;margin-bottom:14px;}
.tab-btn{flex:1;padding:12px;border-radius:10px;border:1px solid var(--border);background:var(--panel);color:var(--muted);cursor:pointer;transition:.25s;}
.tab-btn.active{background:var(--gold);color:var(--ink);}
.auth-form{display:none;background:var(--panel);padding:28px;border-radius:14px;border:1px solid var(--border);}
.auth-form.active{display:block;}

input,select{display:block;width:100%;padding:12px;margin-top:8px;border-radius:10px;border:1px solid var(--border);background:#101012;color:var(--text);}
input:focus,select:focus{border-color:var(--gold);outline:none;}
.btn{display:block;width:100%;padding:12px;margin-top:14px;border:none;border-radius:10px;background:var(--gold);color:var(--ink);font-weight:600;font-size:14px;cursor:pointer;transition:.25s;}
.btn:hover{background:var(--gold-light);transform:translateY(-2px);}
.btn-danger{background:var(--danger);color:#fff;}
.btn-danger:hover{filter:brightness(1.1);}

.alert{padding:12px;border-radius:8px;margin-bottom:14px;font-size:14px;border:1px solid;}
.alert.error{background:rgba(255,0,0,0.1);border-color:rgba(255,0,0,0.3);color:#ff6b6b;}
.alert.success{background:rgba(0,255,100,0.1);border-color:rgba(0,255,100,0.3);color:#51cf66;}

.settings-layout{display:grid;grid-template-columns:240px 1fr;gap:24px;max-width:1100px;margin:40px auto;padding:0 25px;}
.settings-sidebar{background:var(--panel);border:1px solid var(--border);padding:16px;border-radius:14px;height:fit-content;position:sticky;top:24px;}
.sidebar-item{padding:12px 14px;border-radius:8px;cursor:pointer;color:var(--muted);transition:.2s;display:flex;align-items:center;gap:10px;margin-bottom:4px;font-size:14px;}
.sidebar-item i{width:18px;}
.sidebar-item:hover{background:var(--gold-dim);color:var(--text);transform:translateX(4px);}
.sidebar-item.active{background:var(--gold);color:var(--ink);}

.settings-content{background:var(--panel);border:1px solid var(--border);padding:32px;border-radius:14px;}
.settings-section{display:none;}
.settings-section.active{display:block;}

.profile-grid{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-top:24px;}
.profile-card{background:#101012;border:1px solid var(--border);border-radius:12px;padding:20px;}
.profile-card-label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:0.05em;margin-bottom:8px;}
.profile-card-value{font-size:16px;color:var(--text);font-weight:500;}

.section-title{font-family:'Playfair Display',serif;font-size:24px;margin-bottom:8px;color:var(--text);}
.section-desc{color:var(--muted);font-size:14px;margin-bottom:24px;}
.form-row{display:grid;grid-template-columns:1fr 1fr;gap:16px;}
.danger-box{border:1px solid rgba(255,107,107,0.3);background:rgba(255,107,107,0.05);border-radius:12px;padding:20px;margin-top:16px;}
.switch{display:flex;align-items:center;gap:10px;margin-top:12px;color:var(--muted);font-size:14px;}
.switch input{width:auto;margin:0;}

@media(max-width:900px){
.settings-layout{grid-template-columns:1fr;}
.settings-sidebar{position:static;}
.form-row,.profile-grid{grid-template-columns:1fr;}
.page-header{flex-direction:column;align-items:flex-start;}
}
</style>
</head>

<body>

<div class="page-header">
    <div class="page-header-left">
        <div class="page-icon"><i class="fas fa-user-gear"></i></div>
        <h1><?= $currentUser? 'Account Settings' : 'Account'?></h1>
    </div>
    <?php if($currentUser):?>
    <a href="?logout=1" class="logout-btn"><i class="fas fa-sign-out-alt"></i> Logout</a>
    <?php endif;?>
</div>

<?php if(!$currentUser):?>

<div class="auth-container">
    <?php if($auth_message):?>
        <div class="alert <?= strpos($auth_message, 'successfully')!== false? 'success' : 'error'?>">
            <?= htmlspecialchars($auth_message)?>
        </div>
    <?php endif;?>

    <div class="auth-tabs">
        <button class="tab-btn active" onclick="switchTab('login')">Login</button>
        <button class="tab-btn" onclick="switchTab('register')">Register</button>
    </div>

    <form method="POST" class="auth-form active" id="login-form">
        <input type="hidden" name="action" value="login">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'])?>">
        <h2>Welcome Back</h2>
        <input type="text" name="username" placeholder="Username or Email" required autocomplete="username">
        <input type="password" name="password" placeholder="Password" required autocomplete="current-password">
        <button type="submit" class="btn">Login</button>
    </form>

    <form method="POST" class="auth-form" id="register-form">
        <input type="hidden" name="action" value="register">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'])?>">
        <h2>Create Account</h2>
        <input type="text" name="username" placeholder="Username" required autocomplete="username">
        <input type="email" name="email" placeholder="Email" required autocomplete="email">
        <input type="password" name="password" placeholder="Password min 8 chars" required autocomplete="new-password">
        <input type="password" name="confirm_password" placeholder="Confirm Password" required autocomplete="new-password">
        <button type="submit" class="btn">Register</button>
    </form>
</div>

<?php else:?>

<div class="settings-layout">
    <div class="settings-sidebar">
        <div class="sidebar-item <?= $active_section==='profile'?'active':''?>" onclick="switchSettings('profile')"><i class="fas fa-id-card"></i> Profile</div>
        <div class="sidebar-item <?= $active_section==='security'?'active':''?>" onclick="switchSettings('security')"><i class="fas fa-shield-halved"></i> Security</div>
        <div class="sidebar-item <?= $active_section==='notifications'?'active':''?>" onclick="switchSettings('notifications')"><i class="fas fa-bell"></i> Notifications</div>
        <div class="sidebar-item <?= $active_section==='privacy'?'active':''?>" onclick="switchSettings('privacy')"><i class="fas fa-user-secret"></i> Privacy</div>
        <div class="sidebar-item <?= $active_section==='billing'?'active':''?>" onclick="switchSettings('billing')"><i class="fas fa-credit-card"></i> Billing</div>
        <div class="sidebar-item <?= $active_section==='danger'?'active':''?>" onclick="switchSettings('danger')"><i class="fas fa-triangle-exclamation"></i> Danger Zone</div>
    </div>

    <div class="settings-content">

        <!-- PROFILE SECTION -->
        <div class="settings-section <?= $active_section==='profile'?'active':''?>" id="profile-section">
            <h2 class="section-title">Profile Information</h2>
            <p class="section-desc">Update your personal details. Account ID is hidden for privacy.</p>
            <?php if($flash && $flash['section']==='profile'):?>
                <div class="alert <?= $flash['type']?>"><?= htmlspecialchars($flash['msg'])?></div>
            <?php endif;?>
            <form method="POST">
                <input type="hidden" name="section" value="profile">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'])?>">
                <div class="form-row">
                    <div><label>Username</label><input type="text" name="username" value="<?= htmlspecialchars($currentUser['username'])?>" required></div>
                    <div><label>Email Address</label><input type="email" name="email" value="<?= htmlspecialchars($currentUser['email'])?>" required></div>
                </div>
                <div class="profile-grid">
                    <div class="profile-card"><div class="profile-card-label">Member Since</div><div class="profile-card-value"><?= date('M d, Y', strtotime($currentUser['created_at']))?></div></div>
                    <div class="profile-card"><div class="profile-card-label">Profile Visibility</div><div class="profile-card-value"><?= ucfirst($currentUser['profile_visibility'])?></div></div>
                </div>
                <button class="btn" type="submit">Save Profile</button>
            </form>
        </div>

        <!-- SECURITY SECTION -->
        <div class="settings-section <?= $active_section==='security'?'active':''?>" id="security-section">
            <h2 class="section-title">Security Settings</h2>
            <p class="section-desc">Change your password to keep your account secure.</p>
            <?php if($flash && $flash['section']==='security'):?>
                <div class="alert <?= $flash['type']?>"><?= htmlspecialchars($flash['msg'])?></div>
            <?php endif;?>
            <form method="POST">
                <input type="hidden" name="section" value="security">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'])?>">
                <input type="password" name="current_password" placeholder="Current Password" required autocomplete="current-password">
                <input type="password" name="new_password" placeholder="New Password" required autocomplete="new-password">
                <input type="password" name="confirm_new_password" placeholder="Confirm New Password" required autocomplete="new-password">
                <button class="btn" type="submit">Update Password</button>
            </form>
        </div>

        <!-- NOTIFICATIONS SECTION -->
        <div class="settings-section <?= $active_section==='notifications'?'active':''?>" id="notifications-section">
            <h2 class="section-title">Notifications</h2>
            <p class="section-desc">Manage how we contact you about your account.</p>
            <?php if($flash && $flash['section']==='notifications'):?>
                <div class="alert <?= $flash['type']?>"><?= htmlspecialchars($flash['msg'])?></div>
            <?php endif;?>
            <form method="POST">
                <input type="hidden" name="section" value="notifications">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'])?>">
                <label class="switch"><input type="checkbox" name="email_notifications" <?= $currentUser['email_notifications']? 'checked' : ''?>> Email me about account activity and updates</label>
                <button class="btn" type="submit">Save Preferences</button>
            </form>
        </div>

        <!-- PRIVACY SECTION -->
        <div class="settings-section <?= $active_section==='privacy'?'active':''?>" id="privacy-section">
            <h2 class="section-title">Privacy</h2>
            <p class="section-desc">Control who can see your public profile.</p>
            <?php if($flash && $flash['section']==='privacy'):?>
                <div class="alert <?= $flash['type']?>"><?= htmlspecialchars($flash['msg'])?></div>
            <?php endif;?>
            <form method="POST">
                <input type="hidden" name="section" value="privacy">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'])?>">
                <label>Profile Visibility</label>
                <select name="profile_visibility">
                    <option value="private" <?= $currentUser['profile_visibility']==='private'?'selected':''?>>Private - Only you</option>
                    <option value="public" <?= $currentUser['profile_visibility']==='public'?'selected':''?>>Public - Anyone with link</option>
                </select>
                <button class="btn" type="submit">Save Privacy</button>
            </form>
        </div>

        <!-- BILLING SECTION -->
        <div class="settings-section <?= $active_section==='billing'?'active':''?>" id="billing-section">
            <h2 class="section-title">Billing</h2>
            <p class="section-desc">Manage your plan and invoices. Hook this to Stripe/Paystack later.</p>
            <div class="profile-card"><div class="profile-card-label">Current Plan</div><div class="profile-card-value">Free</div></div>
            <button class="btn" type="button" disabled>Upgrade Plan [Coming Soon]</button>
        </div>

        <!-- DANGER ZONE -->
        <div class="settings-section <?= $active_section==='danger'?'active':''?>" id="danger-section">
            <h2 class="section-title" style="color:var(--danger)">Danger Zone</h2>
            <p class="section-desc">Irreversible actions for your account.</p>
            <?php if($flash && $flash['section']==='danger'):?>
                <div class="alert <?= $flash['type']?>"><?= htmlspecialchars($flash['msg'])?></div>
            <?php endif;?>
            <div class="danger-box">
                <h3 style="margin-top:0;">Delete Account</h3>
                <p style="color:var(--muted);font-size:14px;">This will permanently delete your account and all associated data. This cannot be undone.</p>
                <form method="POST" onsubmit="return confirm('Are you sure? This cannot be undone.')">
                    <input type="hidden" name="section" value="danger">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'])?>">
                    <input type="password" name="confirm_delete_password" placeholder="Enter your password to confirm" required autocomplete="current-password">
                    <button class="btn btn-danger" type="submit">Delete My Account</button>
                </form>
            </div>
        </div>
    </div>
</div>

<?php endif;?>

<script>
const initialTab = "<?= $active_section?>";

/* TAB SWITCHER FOR LOGIN/REGISTER */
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

/* SETTINGS TAB SWITCHER - uses URL param so refresh keeps the tab */
function switchSettings(section){
    window.location.href = "<?= $_SERVER['PHP_SELF']?>?tab=" + section;
}

document.addEventListener('DOMContentLoaded', function(){
    if(document.getElementById('login-form')) switchTab('login');
});
</script>

</body>
</html>