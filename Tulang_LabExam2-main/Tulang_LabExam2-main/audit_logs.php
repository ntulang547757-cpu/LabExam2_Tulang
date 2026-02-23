<?php
// ============================================
// AUDIT LOGS PAGE
// ============================================

ini_set('session.cookie_httponly', 1);
ini_set('session.use_only_cookies', 1);

session_start();

include("db.php");
include("csrf.php");

// --- Access Control: Admin only ---
if (!isset($_SESSION['user']) || $_SESSION['role'] !== 'admin') {
    header("Location: login.php");
    exit();
}

// --- Session Timeout ---
$timeout = 1800;
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > $timeout) {
    session_unset();
    session_destroy();
    header("Location: login.php?timeout=1");
    exit();
}
$_SESSION['last_activity'] = time();

// Fetch audit trail data
$audit_query = "SELECT a.id, u.username, a.event_type, a.event_description, a.ip_address, a.event_timestamp
                FROM audit_trail a
                LEFT JOIN users u ON a.user_id = u.id
                ORDER BY a.event_timestamp DESC";
$audit_result = $conn->query($audit_query);

// Fetch login attempts data
$login_attempts_query = "SELECT id, username, ip_address, attempted_at, success
                         FROM login_attempts
                         ORDER BY attempted_at DESC";
$login_attempts_result = $conn->query($login_attempts_query);

?>

<!DOCTYPE html>
<html>
<head>
    <title>Audit Logs</title>
    <link rel="stylesheet" href="style.css?v=1.1">
</head>
<body>

<div class="container-wide">

    <div class="top-bar">
        <div>
            <h2>Welcome, <?php echo htmlspecialchars($_SESSION['user'], ENT_QUOTES, 'UTF-8'); ?>
                <span class="role-badge"><?php echo htmlspecialchars($_SESSION['role'], ENT_QUOTES, 'UTF-8'); ?></span>
            </h2>
        </div>
        <div class="nav-links">
            <a href="dashboard.php">Return</a>
        </div>
    </div>

    <div class="card">
        <h3>Audit Trail</h3>
        <div class="table-wrapper">
            <table>
                <tr>
                    <th>ID</th>
                    <th>User</th>
                    <th>Event Type</th>
                    <th>Description</th>
                    <th>IP Address</th>
                    <th>Timestamp</th>
                </tr>
                <?php if ($audit_result && $audit_result->num_rows > 0):
                    while ($row = $audit_result->fetch_assoc()): ?>
                    <tr>
                        <td><?php echo intval($row['id']); ?></td>
                        <td><?php echo htmlspecialchars($row['username'] ?? 'System', ENT_QUOTES, 'UTF-8'); ?></td>
                        <td><?php echo htmlspecialchars($row['event_type'], ENT_QUOTES, 'UTF-8'); ?></td>
                        <td><?php echo htmlspecialchars($row['event_description'], ENT_QUOTES, 'UTF-8'); ?></td>
                        <td><?php echo htmlspecialchars($row['ip_address'], ENT_QUOTES, 'UTF-8'); ?></td>
                        <td><?php echo htmlspecialchars($row['event_timestamp'], ENT_QUOTES, 'UTF-8'); ?></td>
                    </tr>
                    <?php endwhile;
                else: ?>
                    <tr><td colspan="6" class="no-data">No audit trail events found.</td></tr>
                <?php endif; ?>
            </table>
        </div>

        <h3 style="margin-top: 40px;">Login Attempts</h3>
        <div class="table-wrapper">
            <table>
                <tr>
                    <th>ID</th>
                    <th>Username</th>
                    <th>IP Address</th>
                    <th>Timestamp</th>
                    <th>Status</th>
                </tr>
                <?php if ($login_attempts_result && $login_attempts_result->num_rows > 0):
                    while ($row = $login_attempts_result->fetch_assoc()): ?>
                    <tr>
                        <td><?php echo intval($row['id']); ?></td>
                        <td><?php echo htmlspecialchars($row['username'], ENT_QUOTES, 'UTF-8'); ?></td>
                        <td><?php echo htmlspecialchars($row['ip_address'], ENT_QUOTES, 'UTF-8'); ?></td>
                        <td><?php echo htmlspecialchars($row['attempted_at'], ENT_QUOTES, 'UTF-8'); ?></td>
                        <td><?php echo $row['success'] ? '<span class="status-success">Success</span>' : '<span class="status-failed">Failed</span>'; ?></td>
                    </tr>
                    <?php endwhile;
                else: ?>
                    <tr><td colspan="5" class="no-data">No login attempts found.</td></tr>
                <?php endif; ?>
            </table>
        </div>
    </div>

</div>

</body>
</html>
