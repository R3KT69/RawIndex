<?php
$maxFileSize = 1024 * 1024 * 1024;
$blockedExtensions = [
    'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar',
    'htaccess', 'htpasswd', 'cgi', 'pl', 'shtml', 'asp', 'aspx', 'jsp'
];
$ignore = ['.', '..', 'index.php', 'labels.json', 'meta.json', '.htaccess'];

function parseIniBytes($val) {
    $val = trim((string)$val);
    if ($val === '' || $val === '-1') return PHP_INT_MAX;
    $last = strtolower($val[strlen($val) - 1]);
    $num = (float)$val;
    if ($num <= 0) return PHP_INT_MAX;
    switch ($last) {
        case 'g': $num *= 1024;
        case 'm': $num *= 1024;
        case 'k': $num *= 1024;
    }
    return (int)$num;
}

$serverLimit = min(
    parseIniBytes(ini_get('upload_max_filesize')),
    parseIniBytes(ini_get('post_max_size'))
);
$chunkSize = min(8 * 1024 * 1024, max(256 * 1024, (int)($serverLimit * 0.8)));

$labelsFile = __DIR__ . '/labels.json';
$labels = file_exists($labelsFile) ? json_decode(file_get_contents($labelsFile), true) : [];
if (!is_array($labels)) $labels = [];

$metaFile = __DIR__ . '/meta.json';
$meta = file_exists($metaFile) ? json_decode(file_get_contents($metaFile), true) : [];
if (!is_array($meta)) $meta = [];

$isLocalAdmin = in_array($_SERVER['REMOTE_ADDR'], ['127.0.0.1', '::1']);
$cookieClientId = isset($_COOKIE['rawindex_cid']) && preg_match('/^[a-f0-9]{16,32}$/', $_COOKIE['rawindex_cid'])
    ? $_COOKIE['rawindex_cid']
    : '';
$viewerOwnerHash = $cookieClientId !== '' ? hash('sha256', $cookieClientId) : '';

function validateFilename($origName, $blockedExtensions, $ignore) {
    $safeName = basename($origName);
    $safeName = preg_replace('/[\x00-\x1F\x7F\/\\\\]/', '', $safeName);
    $safeName = ltrim($safeName, '. ');
    if ($safeName === '') return [null, 'Invalid filename.'];

    $ext = strtolower(pathinfo($safeName, PATHINFO_EXTENSION));
    $hasBlockedDoubleExt = preg_match('/\.(php\d*|phtml|phar|htaccess)(\.|$)/i', $safeName);
    if (in_array($ext, $blockedExtensions, true) || $hasBlockedDoubleExt || in_array(strtolower($safeName), $ignore, true)) {
        return [null, htmlspecialchars($safeName) . ': File type not allowed.'];
    }
    return [$safeName, null];
}

function getFileTypeBadge($file) {
    $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));
    $map = [
        'ext-img'  => ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg', 'ico', 'heic', 'heif', 'avif', 'tif', 'tiff'],
        'ext-zip'  => ['zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'tgz'],
        'ext-disk' => ['img', 'iso', 'dmg', 'vhd', 'vhdx', 'vmdk', 'bin'],
        'ext-exe'  => ['exe', 'msi', 'bat', 'cmd', 'apk', 'deb', 'rpm', 'appimage', 'app', 'sh'],
        'ext-txt'  => ['txt', 'md', 'log', 'csv', 'rtf', 'pdf', 'doc', 'docx', 'odt', 'xls', 'xlsx', 'ppt', 'pptx'],
        'ext-vid'  => ['mp4', 'mkv', 'avi', 'mov', 'webm', 'flv', 'wmv', 'm4v'],
        'ext-aud'  => ['mp3', 'wav', 'flac', 'ogg', 'aac', 'm4a', 'wma', 'opus'],
        'ext-code' => ['json', 'xml', 'yaml', 'yml', 'ini', 'cfg', 'conf', 'js', 'ts', 'css', 'html', 'htm', 'py', 'c', 'cpp', 'java', 'go', 'rs', 'sql'],
    ];

    $class = 'ext-other';
    foreach ($map as $cls => $exts) {
        if (in_array($ext, $exts, true)) {
            $class = $cls;
            break;
        }
    }

    $label = $ext !== '' ? strtoupper($ext) : 'FILE';
    return [$class, $label];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
    header('Content-Type: application/json');

    if (stripos($contentType, 'application/json') !== false) {
        $input = json_decode(file_get_contents('php://input'), true);
        if (!is_array($input)) {
            http_response_code(400);
            echo json_encode(['status' => 'error', 'error' => 'Invalid JSON.']);
            exit;
        }

        if (($input['action'] ?? '') === 'delete' && isset($input['file'])) {
            $file = basename($input['file']);
            $path = __DIR__ . '/' . $file;

            if (
                $file === '' ||
                in_array(strtolower($file), $ignore, true) ||
                strpos($file, '.upload_') === 0 ||
                !is_file($path)
            ) {
                http_response_code(400);
                echo json_encode(['status' => 'error', 'error' => 'File not found.']);
                exit;
            }

            $reqClientId = isset($input['client_id']) && preg_match('/^[a-f0-9]{16,32}$/', (string)$input['client_id'])
                ? (string)$input['client_id']
                : $cookieClientId;
            $reqOwnerHash = $reqClientId !== '' ? hash('sha256', $reqClientId) : '';

            $canDelete = $isLocalAdmin;
            if (!$canDelete && isset($meta[$file]['owner_hash']) && $reqOwnerHash !== '') {
                $canDelete = hash_equals($meta[$file]['owner_hash'], $reqOwnerHash);
            }

            if (!$canDelete) {
                http_response_code(403);
                echo json_encode(['status' => 'error', 'error' => 'You can only delete your own files.']);
                exit;
            }

            if (!@unlink($path)) {
                http_response_code(500);
                echo json_encode(['status' => 'error', 'error' => 'Failed to delete file.']);
                exit;
            }

            if (isset($meta[$file])) {
                unset($meta[$file]);
                file_put_contents($metaFile, json_encode($meta, JSON_PRETTY_PRINT));
            }
            if (isset($labels[$file])) {
                unset($labels[$file]);
                file_put_contents($labelsFile, json_encode($labels, JSON_PRETTY_PRINT));
            }

            echo json_encode(['status' => 'ok']);
            exit;
        }

        if ($isLocalAdmin && isset($input['file'], $input['label'])) {
            $file = basename($input['file']);
            $label = trim($input['label']);

            if ($label === '') {
                unset($labels[$file]);
            } else {
                $labels[$file] = $label;
            }

            file_put_contents($labelsFile, json_encode($labels, JSON_PRETTY_PRINT));
            echo json_encode(['status' => 'ok']);
            exit;
        }

        http_response_code(403);
        echo json_encode(['status' => 'error', 'error' => 'Forbidden.']);
        exit;
    }

    if (empty($_POST) && empty($_FILES) && !empty($_SERVER['CONTENT_LENGTH'])) {
        http_response_code(413);
        echo json_encode(['status' => 'error', 'error' => 'Chunk exceeds server upload limit.']);
        exit;
    }

    $action   = $_POST['action'] ?? 'chunk';
    $uploadId = $_POST['upload_id'] ?? '';
    $origName = $_POST['filename'] ?? '';

    if (!preg_match('/^[a-f0-9]{16,32}$/', $uploadId)) {
        http_response_code(400);
        echo json_encode(['status' => 'error', 'error' => 'Invalid upload ID.']);
        exit;
    }

    list($safeName, $nameErr) = validateFilename($origName, $blockedExtensions, $ignore);
    if ($nameErr !== null) {
        http_response_code(400);
        echo json_encode(['status' => 'error', 'error' => $nameErr]);
        exit;
    }

    $partFile = __DIR__ . '/.upload_' . $uploadId . '.part';

    if ($action === 'finalize') {
        $expectedSize = isset($_POST['expected_size']) ? (int)$_POST['expected_size'] : -1;
        $sender = trim((string)($_POST['sender'] ?? ''));
        $sender = preg_replace('/[\x00-\x1F\x7F]/', '', $sender);
        $sender = function_exists('mb_substr') ? mb_substr($sender, 0, 40) : substr($sender, 0, 40);
        $clientId = isset($_POST['client_id']) && preg_match('/^[a-f0-9]{16,32}$/', (string)$_POST['client_id'])
            ? (string)$_POST['client_id']
            : $cookieClientId;

        if ($sender === '' || $clientId === '') {
            @unlink($partFile);
            http_response_code(400);
            echo json_encode(['status' => 'error', 'error' => 'User name and session are required.']);
            exit;
        }

        if ($expectedSize < 0 || $expectedSize > $maxFileSize) {
            @unlink($partFile);
            http_response_code(400);
            echo json_encode(['status' => 'error', 'error' => 'Invalid file size.']);
            exit;
        }

        clearstatcache(true, $partFile);
        if (!file_exists($partFile) || filesize($partFile) !== $expectedSize) {
            @unlink($partFile);
            http_response_code(400);
            echo json_encode(['status' => 'error', 'error' => 'Upload incomplete or size mismatch.']);
            exit;
        }

        $ext = pathinfo($safeName, PATHINFO_EXTENSION);
        $base = pathinfo($safeName, PATHINFO_FILENAME);
        $targetName = $safeName;
        $counter = 1;
        while (file_exists(__DIR__ . '/' . $targetName)) {
            $targetName = $ext !== '' ? "{$base}_{$counter}.{$ext}" : "{$base}_{$counter}";
            $counter++;
        }

        if (!@rename($partFile, __DIR__ . '/' . $targetName)) {
            @unlink($partFile);
            http_response_code(500);
            echo json_encode(['status' => 'error', 'error' => 'Failed to finalize uploaded file.']);
            exit;
        }

        $meta[$targetName] = [
            'sender' => $sender,
            'owner_hash' => hash('sha256', $clientId)
        ];
        file_put_contents($metaFile, json_encode($meta, JSON_PRETTY_PRINT));

        echo json_encode(['status' => 'ok', 'file' => $targetName]);
        exit;
    }

    $offset = isset($_POST['offset']) ? (int)$_POST['offset'] : -1;
    if ($offset < 0 || !isset($_FILES['chunk']) || $_FILES['chunk']['error'] !== UPLOAD_ERR_OK) {
        $errCode = $_FILES['chunk']['error'] ?? 'missing';
        http_response_code(400);
        echo json_encode(['status' => 'error', 'error' => "Chunk upload failed (code: {$errCode})."]);
        exit;
    }

    $incomingSize = filesize($_FILES['chunk']['tmp_name']);
    if (($offset + $incomingSize) > $maxFileSize) {
        @unlink($partFile);
        http_response_code(413);
        echo json_encode(['status' => 'error', 'error' => 'File exceeds maximum allowed size of 1 GB.']);
        exit;
    }

    if ($offset === 0) {
        foreach (glob(__DIR__ . '/.upload_*.part') ?: [] as $oldPart) {
            if (is_file($oldPart) && (time() - filemtime($oldPart)) > 86400) {
                @unlink($oldPart);
            }
        }
    }

    $out = @fopen($partFile, 'c+b');
    $in  = @fopen($_FILES['chunk']['tmp_name'], 'rb');
    if (!$out || !$in) {
        if ($out) fclose($out);
        if ($in) fclose($in);
        http_response_code(500);
        echo json_encode(['status' => 'error', 'error' => 'Failed to write chunk (check folder permissions).']);
        exit;
    }

    flock($out, LOCK_EX);
    fseek($out, $offset);
    stream_copy_to_stream($in, $out);
    fflush($out);
    flock($out, LOCK_UN);
    fclose($out);
    fclose($in);

    echo json_encode(['status' => 'chunk_ok', 'offset' => $offset]);
    exit;
}

function formatSize($bytes) {
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    for ($i = 0; $bytes >= 1024 && $i < count($units) - 1; $i++) {
        $bytes /= 1024;
    }
    return round($bytes, 2) . ' ' . $units[$i];
}

$files = array_filter(scandir(__DIR__), function($f) use ($ignore) {
    if (in_array($f, $ignore, true)) return false;
    if (strpos($f, '.upload_') === 0 && substr($f, -5) === '.part') return false;
    return true;
});

usort($files, function($a, $b) {
    return filemtime(__DIR__ . '/' . $b) <=> filemtime(__DIR__ . '/' . $a);
});
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Shared Directory</title>
    <style>
        :root {
            --bg: #121212;
            --surface: #1e1e1e;
            --border: #2e2e2e;
            --text: #e0e0e0;
            --muted: #888888;
            --accent: #3b82f6;
            --accent-hover: #2563eb;
            --tag-bg: #263859;
            --tag-text: #93c5fd;
            --error: #ef4444;
            --error-hover: #dc2626;
            --success: #22c55e;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            background-color: var(--bg);
            color: var(--text);
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            padding: 2rem;
            line-height: 1.5;
        }
        .container {
            max-width: 960px;
            margin: 0 auto;
        }
        header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1.5rem;
            padding-bottom: 1rem;
            border-bottom: 1px solid var(--border);
            gap: 1rem;
            flex-wrap: wrap;
        }
        h1 { font-size: 1.4rem; font-weight: 600; font-family: monospace; }
        .header-right {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            flex-wrap: wrap;
        }
        .badge {
            font-size: 0.75rem;
            padding: 0.25rem 0.6rem;
            border-radius: 4px;
            background: var(--surface);
            border: 1px solid var(--border);
            color: var(--muted);
        }
        .badge-admin {
            background: #2b1f3b;
            border-color: #4c336b;
            color: #d8b4fe;
        }
        .user-pill {
            font-size: 0.78rem;
            padding: 0.25rem 0.65rem;
            border-radius: 4px;
            background: #1a2a3a;
            border: 1px solid #2b4561;
            color: #93c5fd;
            cursor: pointer;
            transition: background 0.15s;
        }
        .user-pill:hover { background: #23394f; }
        .upload-zone {
            background: var(--surface);
            border: 2px dashed var(--border);
            border-radius: 8px;
            padding: 1.25rem;
            margin-bottom: 1rem;
            text-align: center;
            transition: border-color 0.15s, background 0.15s;
        }
        .upload-zone.dragover {
            border-color: var(--accent);
            background: #222630;
        }
        .upload-actions {
            display: flex;
            justify-content: center;
            gap: 0.65rem;
            flex-wrap: wrap;
            margin-bottom: 0.5rem;
        }
        .btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.4rem;
            border: 1px solid var(--border);
            background: #282828;
            color: var(--text);
            padding: 0.5rem 0.95rem;
            border-radius: 6px;
            font-size: 0.85rem;
            font-weight: 500;
            cursor: pointer;
            transition: background 0.15s, border-color 0.15s;
        }
        .btn:hover { background: #333; border-color: #444; }
        .btn:disabled { opacity: 0.5; cursor: not-allowed; }
        .btn-primary {
            background: var(--accent);
            border-color: var(--accent);
            color: #fff;
        }
        .btn-primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
        .upload-hint {
            font-size: 0.78rem;
            color: var(--muted);
        }
        .staging-area {
            display: none;
            margin-top: 1rem;
            padding-top: 1rem;
            border-top: 1px solid var(--border);
            text-align: left;
        }
        .staging-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 0.5rem;
            margin-bottom: 0.75rem;
            font-size: 0.85rem;
            color: var(--muted);
            flex-wrap: wrap;
        }
        .preview-grid {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            max-height: 180px;
            overflow-y: auto;
            margin-bottom: 0.85rem;
            padding: 0.25rem 0;
        }
        .preview-item {
            position: relative;
            display: flex;
            align-items: center;
            gap: 0.45rem;
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 0.3rem 0.45rem;
            font-size: 0.78rem;
            max-width: 210px;
        }
        .preview-thumb {
            width: 36px;
            height: 36px;
            object-fit: cover;
            border-radius: 4px;
            flex-shrink: 0;
            background: #252525;
        }
        .preview-name {
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        .preview-remove {
            background: none;
            border: none;
            color: var(--muted);
            cursor: pointer;
            font-size: 1rem;
            line-height: 1;
            padding: 0 0.2rem;
            flex-shrink: 0;
        }
        .preview-remove:hover { color: var(--error); }
        .staging-controls {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 0.75rem;
            flex-wrap: wrap;
        }
        .zip-option {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            flex-wrap: wrap;
            font-size: 0.85rem;
        }
        .zip-option label {
            display: inline-flex;
            align-items: center;
            gap: 0.4rem;
            cursor: pointer;
            user-select: none;
        }
        .zip-name-input {
            background: var(--bg);
            border: 1px solid var(--border);
            color: var(--text);
            padding: 0.35rem 0.6rem;
            border-radius: 5px;
            font-size: 0.82rem;
            width: 210px;
        }
        .zip-name-input:focus { outline: 1px solid var(--accent); }
        .staging-buttons {
            display: flex;
            gap: 0.5rem;
        }
        .progress-wrap {
            display: none;
            width: 100%;
            height: 6px;
            background: var(--bg);
            border-radius: 4px;
            overflow: hidden;
            margin-top: 0.85rem;
        }
        .progress-bar {
            height: 100%;
            width: 0%;
            background: var(--accent);
            transition: width 0.15s;
        }
        .upload-status {
            margin-top: 0.6rem;
            font-size: 0.82rem;
            display: none;
        }
        .upload-status.error { color: var(--error); }
        .upload-status.success { color: var(--success); }
        .search-bar {
            width: 100%;
            padding: 0.7rem 1rem;
            margin-bottom: 1rem;
            background: var(--surface);
            border: 1px solid var(--border);
            color: var(--text);
            border-radius: 6px;
            font-size: 0.9rem;
        }
        .search-bar:focus { outline: 1px solid var(--accent); }
        .file-list {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 8px;
            overflow: hidden;
        }
        .file-row {
            display: grid;
            grid-template-columns: 1fr 110px 150px 175px;
            align-items: center;
            padding: 0.85rem 1.2rem;
            border-bottom: 1px solid var(--border);
            gap: 1rem;
            transition: background 0.15s;
        }
        .file-row:last-child { border-bottom: none; }
        .file-row:hover { background: #252525; }
        .file-header {
            background: #181818;
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--muted);
            font-weight: 600;
        }
        .file-info { display: flex; flex-direction: column; gap: 0.3rem; min-width: 0; }
        .file-name {
            font-weight: 500;
            color: var(--text);
            text-decoration: none;
            word-break: break-all;
            display: flex;
            align-items: center;
            gap: 0.55rem;
        }
        .ext-badge {
            display: inline-block;
            font-family: monospace;
            font-size: 0.68rem;
            font-weight: 700;
            letter-spacing: 0.04em;
            padding: 0.12rem 0.45rem;
            border-radius: 4px;
            flex-shrink: 0;
            border: 1px solid transparent;
            text-transform: uppercase;
            line-height: 1.3;
        }
        .ext-img   { background: #143628; color: #6ee7b7; border-color: #1f543e; }
        .ext-zip   { background: #3b2d12; color: #fcd34d; border-color: #5c461a; }
        .ext-disk  { background: #2e1d47; color: #c4b5fd; border-color: #492e70; }
        .ext-exe   { background: #3f181f; color: #fca5a5; border-color: #662631; }
        .ext-txt   { background: #133142; color: #7dd3fc; border-color: #1f4f6b; }
        .ext-vid   { background: #3d1833; color: #f9a8d4; border-color: #612651; }
        .ext-aud   { background: #3d2412; color: #fdba74; border-color: #61391c; }
        .ext-code  { background: #153333; color: #5eead4; border-color: #215252; }
        .ext-other { background: #262626; color: #a3a3a3; border-color: #3a3a3a; }
        .label-wrapper { display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; }
        .sender-tag {
            display: inline-block;
            background: #27272a;
            border: 1px solid #3f3f46;
            color: #d4d4d8;
            font-size: 0.74rem;
            padding: 0.12rem 0.5rem;
            border-radius: 4px;
        }
        .label-tag {
            display: inline-block;
            background: var(--tag-bg);
            color: var(--tag-text);
            font-size: 0.76rem;
            padding: 0.14rem 0.55rem;
            border-radius: 4px;
        }
        .edit-btn {
            background: none;
            border: 1px dashed var(--border);
            color: var(--muted);
            font-size: 0.72rem;
            padding: 0.1rem 0.45rem;
            border-radius: 4px;
            cursor: pointer;
        }
        .edit-btn:hover { color: var(--text); border-color: var(--muted); }
        .label-input {
            background: var(--bg);
            border: 1px solid var(--accent);
            color: var(--text);
            padding: 0.2rem 0.5rem;
            border-radius: 4px;
            font-size: 0.8rem;
            width: 240px;
        }
        .meta { font-size: 0.85rem; color: var(--muted); font-family: monospace; }
        .action-cell {
            display: flex;
            justify-content: flex-end;
            align-items: center;
            gap: 0.4rem;
        }
        .btn-download {
            display: inline-block;
            text-align: center;
            background: var(--accent);
            color: #fff;
            text-decoration: none;
            padding: 0.4rem 0.75rem;
            border-radius: 5px;
            font-size: 0.82rem;
            font-weight: 500;
            transition: background 0.15s;
        }
        .btn-download:hover { background: var(--accent-hover); }
        .btn-delete {
            background: #3b181d;
            border: 1px solid #6b2630;
            color: #fca5a5;
            padding: 0.4rem 0.65rem;
            border-radius: 5px;
            font-size: 0.82rem;
            font-weight: 500;
            cursor: pointer;
            transition: background 0.15s, color 0.15s;
        }
        .btn-delete:hover { background: var(--error-hover); border-color: var(--error-hover); color: #fff; }
        .empty { padding: 2rem; text-align: center; color: var(--muted); }
        .modal-backdrop {
            display: none;
            position: fixed;
            inset: 0;
            background: rgba(0, 0, 0, 0.78);
            align-items: center;
            justify-content: center;
            z-index: 1000;
            padding: 1rem;
        }
        .modal-backdrop.open { display: flex; }
        .modal-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 1.5rem;
            width: 100%;
            max-width: 380px;
            display: flex;
            flex-direction: column;
            gap: 0.85rem;
        }
        .modal-card h2 { font-size: 1.1rem; font-weight: 600; }
        .modal-card p { font-size: 0.85rem; color: var(--muted); }
        .modal-input {
            width: 100%;
            padding: 0.65rem 0.85rem;
            background: var(--bg);
            border: 1px solid var(--border);
            color: var(--text);
            border-radius: 6px;
            font-size: 0.95rem;
        }
        .modal-input:focus { outline: 1px solid var(--accent); }
        .modal-error {
            font-size: 0.8rem;
            color: var(--error);
            display: none;
        }
        .modal-actions {
            display: flex;
            justify-content: flex-end;
            gap: 0.5rem;
        }
        @media (max-width: 680px) {
            body { padding: 1rem; }
            .file-row { grid-template-columns: 1fr auto; }
            .hide-mobile { display: none; }
            .zip-name-input { width: 100%; }
        }
    </style>
</head>
<body>
<div class="container">
    <header>
        <h1>// RawIndex</h1>
        <div class="header-right">
            <span class="badge <?php echo $isLocalAdmin ? 'badge-admin' : ''; ?>">
                <?php echo $isLocalAdmin ? 'Admin Mode' : 'Client Mode'; ?>
            </span>
            <button type="button" id="user-pill" class="user-pill">Name: ...</button>
        </div>
    </header>

    <div id="upload-zone" class="upload-zone">
        <div class="upload-actions">
            <button type="button" id="btn-gallery" class="btn btn-primary">Select Gallery Images</button>
            <button type="button" id="btn-files" class="btn">Select Any Files</button>
        </div>
        <div class="upload-hint">
            Or drag &amp; drop files here &bull; Max file size: <?php echo formatSize($maxFileSize); ?>
        </div>

        <input type="file" id="gallery-input" accept="image/*" multiple hidden>
        <input type="file" id="file-input" multiple hidden>

        <div id="staging-area" class="staging-area">
            <div class="staging-header">
                <span id="staging-summary">0 files selected</span>
                <span>Tip: You can add more images before uploading</span>
            </div>

            <div id="preview-grid" class="preview-grid"></div>

            <div class="staging-controls">
                <div class="zip-option">
                    <label>
                        <input type="checkbox" id="zip-toggle">
                        Zip all into one .zip file
                    </label>
                    <input type="text" id="zip-name" class="zip-name-input" placeholder="gallery.zip" style="display: none;">
                </div>
                <div class="staging-buttons">
                    <button type="button" id="btn-clear" class="btn">Clear</button>
                    <button type="button" id="btn-upload" class="btn btn-primary">Upload</button>
                </div>
            </div>
        </div>

        <div id="progress-wrap" class="progress-wrap">
            <div id="progress-bar" class="progress-bar"></div>
        </div>
        <div id="upload-status" class="upload-status"></div>
    </div>

    <input type="text" id="search" class="search-bar" placeholder="Filter files by name, extension, sender, or label...">

    <div class="file-list">
        <div class="file-row file-header">
            <div>File / Details</div>
            <div class="hide-mobile">Size</div>
            <div class="hide-mobile">Date Modified</div>
            <div style="text-align: right;">Action</div>
        </div>

        <?php if (empty($files)): ?>
            <div class="empty">No files in directory.</div>
        <?php else: ?>
            <?php foreach ($files as $file):
                $path = __DIR__ . '/' . $file;
                if (is_dir($path)) continue;
                $size = formatSize(filesize($path));
                $date = date("Y-m-d H:i", filemtime($path));
                $label = $labels[$file] ?? '';
                $sender = $meta[$file]['sender'] ?? 'Host';
                $ownerHash = $meta[$file]['owner_hash'] ?? '';
                $canDelete = $isLocalAdmin || ($viewerOwnerHash !== '' && $ownerHash !== '' && hash_equals($ownerHash, $viewerOwnerHash));
                list($extClass, $extLabel) = getFileTypeBadge($file);
            ?>
            <div class="file-row item-row" data-search="<?php echo htmlspecialchars(strtolower($file . ' ' . $extLabel . ' ' . $sender . ' ' . $label)); ?>">
                <div class="file-info">
                    <span class="file-name">
                        <span class="ext-badge <?php echo $extClass; ?>"><?php echo htmlspecialchars($extLabel); ?></span>
                        <span><?php echo htmlspecialchars($file); ?></span>
                    </span>
                    <div class="label-wrapper" data-file="<?php echo htmlspecialchars($file); ?>">
                        <span class="sender-tag">From: <?php echo htmlspecialchars($sender); ?></span>
                        <?php if ($label !== ''): ?>
                            <span class="label-tag"><?php echo htmlspecialchars($label); ?></span>
                        <?php endif; ?>
                        <?php if ($isLocalAdmin): ?>
                            <button class="edit-btn" onclick="editLabel(this)">
                                <?php echo $label === '' ? '+ Add Label' : 'Edit'; ?>
                            </button>
                        <?php endif; ?>
                    </div>
                </div>
                <div class="meta hide-mobile"><?php echo $size; ?></div>
                <div class="meta hide-mobile"><?php echo $date; ?></div>
                <div class="action-cell">
                    <a class="btn-download" href="<?php echo rawurlencode($file); ?>" download>Download</a>
                    <?php if ($canDelete): ?>
                        <button type="button" class="btn-delete" data-file="<?php echo htmlspecialchars($file); ?>" onclick="deleteFile(this)">Delete</button>
                    <?php endif; ?>
                </div>
            </div>
            <?php endforeach; ?>
        <?php endif; ?>
    </div>
</div>

<div id="name-modal" class="modal-backdrop">
    <div class="modal-card">
        <h2>Set Your Name</h2>
        <p>Your name is required to tag files you upload. It will stay saved in this browser.</p>
        <input type="text" id="name-input" class="modal-input" maxlength="40" placeholder="Enter your name...">
        <div id="name-error" class="modal-error">Please enter a valid name.</div>
        <div class="modal-actions">
            <button type="button" id="btn-name-cancel" class="btn" style="display: none;">Cancel</button>
            <button type="button" id="btn-name-save" class="btn btn-primary">Save</button>
        </div>
    </div>
</div>

<script>
const MAX_FILE_SIZE = <?php echo (int)$maxFileSize; ?>;
let activeChunkSize = <?php echo (int)$chunkSize; ?>;
const PARALLEL_CHUNKS = 3;
const STORAGE_NAME_KEY = 'rawindex_name';
const STORAGE_CID_KEY = 'rawindex_cid';

function generateHexId() {
    const bytes = new Uint8Array(12);
    if (window.crypto && crypto.getRandomValues) {
        crypto.getRandomValues(bytes);
    } else {
        for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function getCookie(name) {
    const match = document.cookie.match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
    return match ? decodeURIComponent(match[1]) : '';
}

function setClientCookie(cid) {
    document.cookie = `rawindex_cid=${encodeURIComponent(cid)}; path=/; max-age=31536000; SameSite=Lax`;
}

function getClientId() {
    let cid = localStorage.getItem(STORAGE_CID_KEY);
    if (!cid || !/^[a-f0-9]{16,32}$/.test(cid)) {
        cid = getCookie('rawindex_cid');
        if (!cid || !/^[a-f0-9]{16,32}$/.test(cid)) {
            cid = generateHexId();
        }
        localStorage.setItem(STORAGE_CID_KEY, cid);
    }
    const existingCookie = getCookie('rawindex_cid');
    if (existingCookie !== cid) {
        setClientCookie(cid);
        if (!sessionStorage.getItem('rawindex_cid_synced')) {
            sessionStorage.setItem('rawindex_cid_synced', '1');
            location.reload();
        }
    }
    return cid;
}

const CLIENT_ID = getClientId();

const userPill = document.getElementById('user-pill');
const nameModal = document.getElementById('name-modal');
const nameInput = document.getElementById('name-input');
const nameError = document.getElementById('name-error');
const btnNameSave = document.getElementById('btn-name-save');
const btnNameCancel = document.getElementById('btn-name-cancel');

function getUserName() {
    return (localStorage.getItem(STORAGE_NAME_KEY) || '').trim();
}

function updateUserPill() {
    const name = getUserName();
    userPill.textContent = name ? `Name: ${name}` : 'Set Name';
}

function openNameModal(allowCancel) {
    nameInput.value = getUserName();
    nameError.style.display = 'none';
    btnNameCancel.style.display = allowCancel ? 'inline-flex' : 'none';
    nameModal.classList.add('open');
    setTimeout(() => nameInput.focus(), 20);
}

function saveUserName() {
    const val = nameInput.value.trim().replace(/[\x00-\x1F\x7F]/g, '').slice(0, 40);
    if (!val) {
        nameError.style.display = 'block';
        nameInput.focus();
        return;
    }
    localStorage.setItem(STORAGE_NAME_KEY, val);
    setClientCookie(CLIENT_ID);
    nameModal.classList.remove('open');
    updateUserPill();
}

btnNameSave.addEventListener('click', saveUserName);
btnNameCancel.addEventListener('click', () => {
    if (getUserName()) nameModal.classList.remove('open');
});
nameInput.addEventListener('keydown', e => {
    if (e.key === 'Enter') saveUserName();
    if (e.key === 'Escape' && getUserName()) nameModal.classList.remove('open');
});
userPill.addEventListener('click', () => openNameModal(!!getUserName()));

updateUserPill();
if (!getUserName()) {
    openNameModal(false);
}

document.getElementById('search').addEventListener('input', function(e) {
    const q = e.target.value.toLowerCase();
    document.querySelectorAll('.item-row').forEach(row => {
        row.style.display = row.dataset.search.includes(q) ? '' : 'none';
    });
});

const uploadZone = document.getElementById('upload-zone');
const galleryInput = document.getElementById('gallery-input');
const fileInput = document.getElementById('file-input');
const btnGallery = document.getElementById('btn-gallery');
const btnFiles = document.getElementById('btn-files');
const stagingArea = document.getElementById('staging-area');
const stagingSummary = document.getElementById('staging-summary');
const previewGrid = document.getElementById('preview-grid');
const zipToggle = document.getElementById('zip-toggle');
const zipNameInput = document.getElementById('zip-name');
const btnClear = document.getElementById('btn-clear');
const btnUpload = document.getElementById('btn-upload');
const progressWrap = document.getElementById('progress-wrap');
const progressBar = document.getElementById('progress-bar');
const uploadStatus = document.getElementById('upload-status');

let queuedFiles = [];

function formatBytes(bytes) {
    const units = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    while (bytes >= 1024 && i < units.length - 1) {
        bytes /= 1024;
        i++;
    }
    return (Math.round(bytes * 100) / 100) + ' ' + units[i];
}

function formatDuration(seconds) {
    if (!isFinite(seconds) || seconds < 1) return '<1s';
    const s = Math.round(seconds);
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    return `${m}m ${s % 60}s`;
}

function defaultZipName() {
    const now = new Date();
    const pad = n => String(n).padStart(2, '0');
    return `gallery_${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}.zip`;
}

function addFilesToQueue(fileList, fromGallery = false) {
    if (!getUserName()) {
        openNameModal(false);
        return;
    }
    for (const file of fileList) {
        const thumbUrl = file.type.startsWith('image/') ? URL.createObjectURL(file) : null;
        queuedFiles.push({ file, thumbUrl });
    }

    if (fromGallery && queuedFiles.length > 1) {
        zipToggle.checked = true;
    }
    if (zipToggle.checked && !zipNameInput.value.trim()) {
        zipNameInput.value = defaultZipName();
    }

    renderStaging();
}

function removeQueuedFile(index) {
    const item = queuedFiles[index];
    if (item && item.thumbUrl) URL.revokeObjectURL(item.thumbUrl);
    queuedFiles.splice(index, 1);
    renderStaging();
}

function clearQueue() {
    queuedFiles.forEach(item => {
        if (item.thumbUrl) URL.revokeObjectURL(item.thumbUrl);
    });
    queuedFiles = [];
    zipToggle.checked = false;
    zipNameInput.value = '';
    renderStaging();
}

function renderStaging() {
    if (queuedFiles.length === 0) {
        stagingArea.style.display = 'none';
        previewGrid.innerHTML = '';
        return;
    }

    stagingArea.style.display = 'block';
    const totalBytes = queuedFiles.reduce((sum, item) => sum + item.file.size, 0);
    stagingSummary.textContent = `${queuedFiles.length} file${queuedFiles.length > 1 ? 's' : ''} selected (${formatBytes(totalBytes)})`;

    previewGrid.innerHTML = '';
    queuedFiles.forEach((item, idx) => {
        const el = document.createElement('div');
        el.className = 'preview-item';

        if (item.thumbUrl) {
            const img = document.createElement('img');
            img.src = item.thumbUrl;
            img.className = 'preview-thumb';
            img.alt = '';
            el.appendChild(img);
        }

        const nameSpan = document.createElement('span');
        nameSpan.className = 'preview-name';
        nameSpan.title = item.file.name;
        nameSpan.textContent = item.file.name;
        el.appendChild(nameSpan);

        const removeBtn = document.createElement('button');
        removeBtn.type = 'button';
        removeBtn.className = 'preview-remove';
        removeBtn.title = 'Remove';
        removeBtn.innerHTML = '&times;';
        removeBtn.addEventListener('click', () => removeQueuedFile(idx));
        el.appendChild(removeBtn);

        previewGrid.appendChild(el);
    });

    updateZipUI();
}

function updateZipUI() {
    zipNameInput.style.display = zipToggle.checked ? 'inline-block' : 'none';
    if (zipToggle.checked && !zipNameInput.value.trim()) {
        zipNameInput.value = defaultZipName();
    }
    btnUpload.textContent = zipToggle.checked ? 'Zip & Upload' : 'Upload';
}

btnGallery.addEventListener('click', () => {
    if (!getUserName()) return openNameModal(false);
    galleryInput.click();
});
btnFiles.addEventListener('click', () => {
    if (!getUserName()) return openNameModal(false);
    fileInput.click();
});

galleryInput.addEventListener('change', () => {
    if (galleryInput.files.length) addFilesToQueue(galleryInput.files, true);
    galleryInput.value = '';
});

fileInput.addEventListener('change', () => {
    if (fileInput.files.length) addFilesToQueue(fileInput.files, false);
    fileInput.value = '';
});

zipToggle.addEventListener('change', updateZipUI);
btnClear.addEventListener('click', clearQueue);

['dragenter', 'dragover'].forEach(evt => {
    uploadZone.addEventListener(evt, e => {
        e.preventDefault();
        uploadZone.classList.add('dragover');
    });
});
['dragleave', 'drop'].forEach(evt => {
    uploadZone.addEventListener(evt, e => {
        e.preventDefault();
        uploadZone.classList.remove('dragover');
    });
});
uploadZone.addEventListener('drop', e => {
    if (e.dataTransfer.files.length) {
        const allImages = Array.from(e.dataTransfer.files).every(f => f.type.startsWith('image/'));
        addFilesToQueue(e.dataTransfer.files, allImages);
    }
});

const crcTable = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    crcTable[n] = c >>> 0;
}

async function computeFileCrc32(file) {
    let crc = 0xFFFFFFFF;
    const step = 4 * 1024 * 1024;
    for (let offset = 0; offset < file.size; offset += step) {
        const buf = await file.slice(offset, offset + step).arrayBuffer();
        const bytes = new Uint8Array(buf);
        for (let i = 0; i < bytes.length; i++) {
            crc = crcTable[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
        }
    }
    return (crc ^ 0xFFFFFFFF) >>> 0;
}

async function buildZipBlob(files, onProgress) {
    const encoder = new TextEncoder();
    const localParts = [];
    const centralParts = [];
    const usedNames = new Set();
    let offset = 0;

    for (let i = 0; i < files.length; i++) {
        const file = files[i];
        if (onProgress) onProgress(i + 1, files.length);

        let entryName = file.name || `image_${i + 1}`;
        const dotIdx = entryName.lastIndexOf('.');
        const base = dotIdx > 0 ? entryName.slice(0, dotIdx) : entryName;
        const ext = dotIdx > 0 ? entryName.slice(dotIdx) : '';
        let uniqueName = entryName;
        let counter = 1;
        while (usedNames.has(uniqueName.toLowerCase())) {
            uniqueName = `${base}_${counter}${ext}`;
            counter++;
        }
        usedNames.add(uniqueName.toLowerCase());

        const nameBytes = encoder.encode(uniqueName);
        const crc = await computeFileCrc32(file);
        const size = file.size;

        const d = new Date(file.lastModified || Date.now());
        const dosTime = ((d.getHours() & 0x1F) << 11) | ((d.getMinutes() & 0x3F) << 5) | ((d.getSeconds() >> 1) & 0x1F);
        const year = Math.max(1980, d.getFullYear()) - 1980;
        const dosDate = ((year & 0x7F) << 9) | (((d.getMonth() + 1) & 0x0F) << 5) | (d.getDate() & 0x1F);

        const localHeader = new ArrayBuffer(30 + nameBytes.length);
        const lv = new DataView(localHeader);
        lv.setUint32(0, 0x04034b50, true);
        lv.setUint16(4, 20, true);
        lv.setUint16(6, 0x0800, true);
        lv.setUint16(8, 0, true);
        lv.setUint16(10, dosTime, true);
        lv.setUint16(12, dosDate, true);
        lv.setUint32(14, crc, true);
        lv.setUint32(18, size, true);
        lv.setUint32(22, size, true);
        lv.setUint16(26, nameBytes.length, true);
        lv.setUint16(28, 0, true);
        new Uint8Array(localHeader, 30).set(nameBytes);

        const centralHeader = new ArrayBuffer(46 + nameBytes.length);
        const cv = new DataView(centralHeader);
        cv.setUint32(0, 0x02014b50, true);
        cv.setUint16(4, 20, true);
        cv.setUint16(6, 20, true);
        cv.setUint16(8, 0x0800, true);
        cv.setUint16(10, 0, true);
        cv.setUint16(12, dosTime, true);
        cv.setUint16(14, dosDate, true);
        cv.setUint32(16, crc, true);
        cv.setUint32(20, size, true);
        cv.setUint32(24, size, true);
        cv.setUint16(28, nameBytes.length, true);
        cv.setUint16(30, 0, true);
        cv.setUint16(32, 0, true);
        cv.setUint16(34, 0, true);
        cv.setUint16(36, 0, true);
        cv.setUint32(38, 0, true);
        cv.setUint32(42, offset, true);
        new Uint8Array(centralHeader, 46).set(nameBytes);

        localParts.push(localHeader, file);
        centralParts.push(centralHeader);
        offset += 30 + nameBytes.length + size;
    }

    const cdSize = centralParts.reduce((sum, buf) => sum + buf.byteLength, 0);

    const eocd = new ArrayBuffer(22);
    const ev = new DataView(eocd);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, files.length, true);
    ev.setUint16(10, files.length, true);
    ev.setUint32(12, cdSize, true);
    ev.setUint32(16, offset, true);
    ev.setUint16(20, 0, true);

    return new Blob([...localParts, ...centralParts, eocd], { type: 'application/zip' });
}

function setBusy(busy) {
    btnUpload.disabled = busy;
    btnClear.disabled = busy;
    btnGallery.disabled = busy;
    btnFiles.disabled = busy;
    zipToggle.disabled = busy;
    zipNameInput.disabled = busy;
}

function sendFormData(formData, onProgress) {
    return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '');
        xhr.upload.addEventListener('progress', e => {
            if (e.lengthComputable && onProgress) onProgress(e.loaded);
        });
        xhr.addEventListener('load', () => {
            let res = null;
            try { res = JSON.parse(xhr.responseText); } catch {}
            if (xhr.status >= 200 && xhr.status < 300 && res && (res.status === 'ok' || res.status === 'chunk_ok')) {
                resolve(res);
            } else {
                const err = new Error((res && res.error) || `Server rejected upload (HTTP ${xhr.status}).`);
                err.httpStatus = xhr.status;
                reject(err);
            }
        });
        xhr.addEventListener('error', () => reject(new Error('Network error during upload.')));
        xhr.send(formData);
    });
}

async function uploadBlobInChunks(blob, filename, senderName, onBytesUploaded) {
    if (blob.size > MAX_FILE_SIZE) {
        throw new Error(`${filename} exceeds the maximum size of ${formatBytes(MAX_FILE_SIZE)}.`);
    }

    let uploadId = generateHexId();
    const inFlight = new Map();
    let completedBytes = 0;

    const emitProgress = () => {
        if (!onBytesUploaded) return;
        let flying = 0;
        for (const v of inFlight.values()) flying += v;
        onBytesUploaded(Math.min(blob.size, completedBytes + flying));
    };

    const uploadSingleChunk = async (idx, start, end) => {
        const chunk = blob.slice(start, end);
        const formData = new FormData();
        formData.append('action', 'chunk');
        formData.append('upload_id', uploadId);
        formData.append('filename', filename);
        formData.append('offset', String(start));
        formData.append('chunk', chunk, 'chunk.bin');

        try {
            await sendFormData(formData, loaded => {
                inFlight.set(idx, Math.min(loaded, chunk.size));
                emitProgress();
            });
            inFlight.delete(idx);
            completedBytes += chunk.size;
            emitProgress();
        } catch (err) {
            inFlight.delete(idx);
            throw err;
        }
    };

    while (true) {
        try {
            await uploadSingleChunk(0, 0, Math.min(activeChunkSize, blob.size));
            break;
        } catch (err) {
            if (err.httpStatus === 413 && activeChunkSize > 256 * 1024) {
                activeChunkSize = activeChunkSize > 1024 * 1024
                    ? Math.min(768 * 1024, Math.floor(activeChunkSize / 2))
                    : Math.max(256 * 1024, Math.floor(activeChunkSize / 2));
                uploadId = generateHexId();
                completedBytes = 0;
                emitProgress();
                continue;
            }
            throw err;
        }
    }

    const remainingOffsets = [];
    for (let start = activeChunkSize; start < blob.size; start += activeChunkSize) {
        remainingOffsets.push({ start, end: Math.min(start + activeChunkSize, blob.size) });
    }

    let nextIdx = 0;
    const workers = [];
    const workerCount = Math.min(PARALLEL_CHUNKS, remainingOffsets.length);
    for (let w = 0; w < workerCount; w++) {
        workers.push((async () => {
            while (nextIdx < remainingOffsets.length) {
                const i = nextIdx++;
                const { start, end } = remainingOffsets[i];
                await uploadSingleChunk(i + 1, start, end);
            }
        })());
    }
    await Promise.all(workers);

    const finalForm = new FormData();
    finalForm.append('action', 'finalize');
    finalForm.append('upload_id', uploadId);
    finalForm.append('filename', filename);
    finalForm.append('expected_size', String(blob.size));
    finalForm.append('sender', senderName);
    finalForm.append('client_id', CLIENT_ID);
    await sendFormData(finalForm);
}

btnUpload.addEventListener('click', async () => {
    const senderName = getUserName();
    if (!senderName) {
        openNameModal(false);
        return;
    }
    if (queuedFiles.length === 0) return;

    setBusy(true);
    setClientCookie(CLIENT_ID);
    progressWrap.style.display = 'block';
    progressBar.style.width = '0%';
    uploadStatus.style.display = 'block';
    uploadStatus.className = 'upload-status';

    try {
        const itemsToUpload = [];

        if (zipToggle.checked) {
            let zipName = zipNameInput.value.trim() || defaultZipName();
            if (!zipName.toLowerCase().endsWith('.zip')) zipName += '.zip';

            uploadStatus.textContent = 'Creating ZIP archive...';
            const filesOnly = queuedFiles.map(item => item.file);
            const zipBlob = await buildZipBlob(filesOnly, (done, total) => {
                uploadStatus.textContent = `Creating ZIP archive (${done}/${total})...`;
            });
            itemsToUpload.push({ blob: zipBlob, name: zipName });
        } else {
            queuedFiles.forEach(item => {
                itemsToUpload.push({ blob: item.file, name: item.file.name });
            });
        }

        const totalBytes = Math.max(1, itemsToUpload.reduce((sum, item) => sum + item.blob.size, 0));
        const startTime = performance.now();
        let uploadedPriorBytes = 0;
        let uploadedCount = 0;
        const errors = [];

        for (let i = 0; i < itemsToUpload.length; i++) {
            const item = itemsToUpload[i];
            try {
                await uploadBlobInChunks(item.blob, item.name, senderName, fileBytes => {
                    const overallBytes = uploadedPriorBytes + fileBytes;
                    const pct = Math.min(100, Math.round((overallBytes / totalBytes) * 100));
                    const elapsed = (performance.now() - startTime) / 1000;
                    const speed = elapsed > 0.3 ? overallBytes / elapsed : 0;
                    const eta = speed > 0 ? (totalBytes - overallBytes) / speed : Infinity;

                    progressBar.style.width = pct + '%';
                    const speedText = speed > 0 ? ` • ${formatBytes(speed)}/s • ~${formatDuration(eta)} left` : '';
                    uploadStatus.textContent = `Uploading ${item.name} (${i + 1}/${itemsToUpload.length})... ${pct}%${speedText}`;
                });
                uploadedCount++;
            } catch (err) {
                errors.push(err.message);
            }
            uploadedPriorBytes += item.blob.size;
        }

        if (errors.length === 0) {
            progressBar.style.width = '100%';
            uploadStatus.className = 'upload-status success';
            uploadStatus.textContent = `Uploaded ${uploadedCount} file(s). Refreshing...`;
            clearQueue();
            setTimeout(() => location.reload(), 600);
        } else {
            uploadStatus.className = 'upload-status error';
            uploadStatus.textContent = errors.join(' | ');
            setBusy(false);
            if (uploadedCount > 0) {
                setTimeout(() => location.reload(), 2000);
            }
        }
    } catch (err) {
        uploadStatus.className = 'upload-status error';
        uploadStatus.textContent = 'Upload failed: ' + err.message;
        setBusy(false);
    }
});

function deleteFile(btn) {
    const file = btn.dataset.file;
    if (!confirm(`Delete "${file}"?`)) return;

    btn.disabled = true;
    fetch('', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete', file: file, client_id: CLIENT_ID })
    })
    .then(r => r.json())
    .then(res => {
        if (res.status === 'ok') {
            location.reload();
        } else {
            alert(res.error || 'Failed to delete file.');
            btn.disabled = false;
        }
    })
    .catch(() => {
        alert('Network error while deleting file.');
        btn.disabled = false;
    });
}

function editLabel(btn) {
    const wrapper = btn.closest('.label-wrapper');
    const file = wrapper.dataset.file;
    const tag = wrapper.querySelector('.label-tag');
    const currentText = tag ? tag.textContent : '';

    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'label-input';
    input.value = currentText;
    input.placeholder = 'Enter label / description...';

    wrapper.innerHTML = '';
    wrapper.appendChild(input);
    input.focus();

    const save = () => {
        const newLabel = input.value.trim();
        fetch('', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ file: file, label: newLabel })
        }).then(() => location.reload());
    };

    input.addEventListener('keydown', e => {
        if (e.key === 'Enter') save();
        if (e.key === 'Escape') location.reload();
    });
    input.addEventListener('blur', save);
}
</script>
</body>
</html>
