<?php
session_start();

if (empty($_SESSION['admin_id'])) {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/koneksi.php';

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $wilayah = isset($_POST['wilayah']) && is_string($_POST['wilayah']) ? trim($_POST['wilayah']) : '';
    $namaSales = isset($_POST['nama_sales']) && is_string($_POST['nama_sales']) ? trim($_POST['nama_sales']) : '';
    $whatsapp = isset($_POST['whatsapp']) && is_string($_POST['whatsapp']) ? trim($_POST['whatsapp']) : '';

    if ($wilayah === '' || strlen($wilayah) > 100 || $namaSales === '' || strlen($namaSales) > 150) {
        $error = 'Wilayah dan nama sales wajib diisi dengan panjang yang valid.';
    } elseif (!preg_match('/\A[0-9]{8,20}\z/', $whatsapp)) {
        $error = 'WhatsApp harus berupa 8 sampai 20 digit, contohnya 6281234567890.';
    } else {
        try {
            $statement = $conn->prepare('INSERT INTO kontak_sales (wilayah, nama_sales, whatsapp) VALUES (?, ?, ?)');
            $statement->bind_param('sss', $wilayah, $namaSales, $whatsapp);
            $statement->execute();
            $statement->close();

            header('Location: admin.php');
            exit;
        } catch (mysqli_sql_exception $exception) {
            error_log('Sales insert failed: ' . $exception->getMessage());
            $error = 'Data kontak sales gagal disimpan. Silakan coba kembali.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Tambah kontak sales PT. Bumi Karya Membangun.">
    <title>Tambah Kontak Sales | PT. Bumi Karya Membangun</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="login-page">
    <main class="login-card">
        <a class="login-home" href="admin.php" aria-label="Kembali ke dashboard admin">
            <img class="login-logo" src="images/logo-bkm.jpg" alt="Logo PT. Bumi Karya Membangun">
        </a>
        <p class="login-eyebrow">RUANG KENDALI</p>
        <h1 class="login-title">Tambah Kontak Sales</h1>

        <?php if ($error !== ''): ?>
            <p class="login-error" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>

        <form class="login-form" action="tambah_kontak_sales.php" method="post">
            <p class="form-field">
                <label for="wilayah">Wilayah</label>
                <input id="wilayah" name="wilayah" type="text" maxlength="100" required>
            </p>
            <p class="form-field">
                <label for="nama_sales">Nama Sales</label>
                <input id="nama_sales" name="nama_sales" type="text" maxlength="150" required>
            </p>
            <p class="form-field">
                <label for="whatsapp">WhatsApp</label>
                <input id="whatsapp" name="whatsapp" type="tel" inputmode="numeric" maxlength="20" placeholder="6281234567890" required>
            </p>
            <button class="button button-primary login-submit" type="submit">Simpan</button>
        </form>
        <a class="login-back" href="admin.php">Kembali ke Dashboard</a>
    </main>
</body>
</html>
