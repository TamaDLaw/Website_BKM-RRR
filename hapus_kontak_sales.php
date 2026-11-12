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

$statement = null;

try {
    $statement = $conn->prepare('DELETE FROM kontak_sales WHERE id = ?');
    $statement->bind_param('i', $id);
    $statement->execute();
} catch (mysqli_sql_exception $exception) {
    error_log('Sales delete failed: ' . $exception->getMessage());
} finally {
    if ($statement instanceof mysqli_stmt) {
        $statement->close();
    }
}

header('Location: admin.php');
exit;
