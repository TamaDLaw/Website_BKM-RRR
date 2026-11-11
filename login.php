<?php
session_start();
require_once __DIR__ . '/koneksi.php';

/*
SQL akun default untuk phpMyAdmin:
INSERT INTO `admin` (`username`, `password`) VALUES
('Tama', '$2y$10$PKoxMIZBRy3YMN8OSpHMEOlDVSqQIPjXtppx1hAe1fqpVzRK1GL2m');
*/

if (!empty($_SESSION['admin_id'])) {
    header('Location: admin.html');
    exit;
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: login.html');
    exit;
}

$username = $_POST['username'] ?? '';
$password = $_POST['password'] ?? '';

if (!is_string($username) || !is_string($password) || $username === '' || $password === '') {
    $error = 'Username atau password salah.';
} else {
    try {
        $statement = $conn->prepare('SELECT id, username, password FROM `admin` WHERE username = ? LIMIT 1');
        $statement->bind_param('s', $username);
        $statement->execute();
        $statement->store_result();
        $statement->bind_result($adminId, $adminUsername, $passwordHash);

        $authenticated = $statement->fetch() && password_verify($password, $passwordHash);
        $statement->close();

        if ($authenticated) {
            session_regenerate_id(true);
            $_SESSION['admin_id'] = (int) $adminId;
            $_SESSION['admin_username'] = $adminUsername;
            header('Location: admin.html');
            exit;
        }

        $error = 'Username atau password salah.';
    } catch (mysqli_sql_exception $exception) {
        error_log('Admin login query failed: ' . $exception->getMessage());
        $error = 'Login belum dapat diproses. Silakan coba kembali.';
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Login admin PT. Bumi Karya Membangun.">
    <title>Login Admin | PT. Bumi Karya Membangun</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="login-page">
    <main class="login-card">
        <a class="login-home" href="index.html" aria-label="Kembali ke beranda BKM">
            <img class="login-logo" src="images/logo-bkm.jpg" alt="Logo PT. Bumi Karya Membangun">
        </a>
        <p class="login-eyebrow">PORTAL KARYAWAN</p>
        <h1 class="login-title">Login Admin</h1>
        <?php if ($error !== ''): ?>
            <p class="login-error" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>
        <form class="login-form" action="login.php" method="post">
            <p class="form-field">
                <label for="username">Username</label>
                <input id="username" name="username" type="text" autocomplete="username" required>
            </p>
            <p class="form-field">
                <label for="password">Password</label>
                <input id="password" name="password" type="password" autocomplete="current-password" required>
            </p>
            <button class="button button-primary login-submit" type="submit">Login</button>
        </form>
        <a class="login-back" href="index.html">Kembali ke Beranda</a>
    </main>
</body>
</html>