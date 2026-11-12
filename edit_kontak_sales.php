<?php
session_start();

if (empty($_SESSION['admin_id'])) {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/koneksi.php';

$isPost = $_SERVER['REQUEST_METHOD'] === 'POST';
$id = $isPost
    ? filter_input(INPUT_POST, 'id', FILTER_VALIDATE_INT)
    : filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if ($id === false || $id === null) {
    header('Location: admin.php');
    exit;
}

$error = '';
$wilayahInput = null;
$namaSalesInput = null;
$whatsappInput = null;

if ($isPost) {
    $wilayahInput = isset($_POST['wilayah']) && is_string($_POST['wilayah']) ? trim($_POST['wilayah']) : '';
    $namaSalesInput = isset($_POST['nama_sales']) && is_string($_POST['nama_sales']) ? trim($_POST['nama_sales']) : '';
    $whatsappInput = isset($_POST['whatsapp']) && is_string($_POST['whatsapp']) ? trim($_POST['whatsapp']) : '';

    if ($wilayahInput === '' || strlen($wilayahInput) > 100
        || $namaSalesInput === '' || strlen($namaSalesInput) > 150
        || $whatsappInput === '' || strlen($whatsappInput) > 20) {
        $error = 'Periksa kembali wilayah, nama sales, dan nomor WhatsApp.';
    } else {
        try {
            $updateStatement = $conn->prepare('UPDATE kontak_sales SET wilayah = ?, nama_sales = ?, whatsapp = ? WHERE id = ?');
            $updateStatement->bind_param('sssi', $wilayahInput, $namaSalesInput, $whatsappInput, $id);
            $updateStatement->execute();
            $updateStatement->close();

            header('Location: admin.php');
            exit;
        } catch (mysqli_sql_exception $exception) {
            error_log('Sales update failed: ' . $exception->getMessage());
            $error = 'Data kontak sales gagal diperbarui. Silakan coba kembali.';
        }
    }
}

try {
    $selectStatement = $conn->prepare('SELECT id, wilayah, nama_sales, whatsapp FROM kontak_sales WHERE id = ?');
    $selectStatement->bind_param('i', $id);
    $selectStatement->execute();
    $selectStatement->bind_result($contactId, $dbWilayah, $dbNamaSales, $dbWhatsapp);
    $contactFound = $selectStatement->fetch();
    $selectStatement->close();
} catch (mysqli_sql_exception $exception) {
    error_log('Sales lookup failed: ' . $exception->getMessage());
    header('Location: admin.php');
    exit;
}

if (!$contactFound) {
    header('Location: admin.php');
    exit;
}

$wilayahValue = $wilayahInput ?? $dbWilayah;
$namaSalesValue = $namaSalesInput ?? $dbNamaSales;
$whatsappValue = $whatsappInput ?? $dbWhatsapp;
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Edit kontak sales PT. Bumi Karya Membangun.">
    <title>Edit Kontak Sales | PT. Bumi Karya Membangun</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="login-page">
    <main class="login-card">
        <a class="login-home" href="admin.php" aria-label="Kembali ke dashboard admin">
            <img class="login-logo" src="images/logo-bkm.jpg" alt="Logo PT. Bumi Karya Membangun">
        </a>
        <p class="login-eyebrow">RUANG KENDALI</p>
        <h1 class="login-title">Edit Kontak Sales</h1>

        <?php if ($error !== ''): ?>
            <p class="login-error" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>

        <form class="login-form" action="edit_kontak_sales.php" method="post">
            <input type="hidden" name="id" value="<?= (int) $contactId ?>">
            <p class="form-field">
                <label for="wilayah">Wilayah</label>
                <input id="wilayah" name="wilayah" type="text" maxlength="100" value="<?= htmlspecialchars($wilayahValue, ENT_QUOTES, 'UTF-8') ?>" required>
            </p>
            <p class="form-field">
                <label for="nama_sales">Nama Sales</label>
                <input id="nama_sales" name="nama_sales" type="text" maxlength="150" value="<?= htmlspecialchars($namaSalesValue, ENT_QUOTES, 'UTF-8') ?>" required>
            </p>
            <p class="form-field">
                <label for="whatsapp">WhatsApp</label>
                <input id="whatsapp" name="whatsapp" type="tel" maxlength="20" value="<?= htmlspecialchars($whatsappValue, ENT_QUOTES, 'UTF-8') ?>" required>
            </p>
            <button class="button button-primary login-submit" type="submit">Simpan Perubahan</button>
        </form>
        <a class="login-back" href="admin.php">Kembali ke Dashboard</a>
    </main>
</body>
</html>
