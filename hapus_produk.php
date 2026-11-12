<?php
session_start();

if (empty($_SESSION['admin_id'])) {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/koneksi.php';

$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if ($id === false || $id === null) {
    header('Location: admin.php');
    exit;
}

$selectStatement = null;
$deleteStatement = null;
$gambar = null;

try {
    $selectStatement = $conn->prepare('SELECT gambar FROM produk WHERE id = ?');
    $selectStatement->bind_param('i', $id);
    $selectStatement->execute();
    $selectStatement->bind_result($gambar);
    $productFound = $selectStatement->fetch();
    $selectStatement->close();
    $selectStatement = null;

    if ($productFound) {
        $deleteStatement = $conn->prepare('DELETE FROM produk WHERE id = ?');
        $deleteStatement->bind_param('i', $id);
        $deleteStatement->execute();
        $productDeleted = $deleteStatement->affected_rows > 0;
        $deleteStatement->close();
        $deleteStatement = null;

        if ($productDeleted && is_string($gambar) && trim($gambar) !== '') {
            $safeFilename = basename($gambar);

            if ($safeFilename !== '.' && $safeFilename !== '..') {
                $imagePath = __DIR__ . '/images/' . $safeFilename;

                if (file_exists($imagePath) && is_file($imagePath) && !unlink($imagePath)) {
                    error_log('Unable to remove product image: ' . $safeFilename);
                }
            }
        }
    }
} catch (mysqli_sql_exception $exception) {
    error_log('Product delete failed: ' . $exception->getMessage());
} finally {
    if ($selectStatement instanceof mysqli_stmt) {
        $selectStatement->close();
    }

    if ($deleteStatement instanceof mysqli_stmt) {
        $deleteStatement->close();
    }
}

header('Location: admin.php');
exit;
