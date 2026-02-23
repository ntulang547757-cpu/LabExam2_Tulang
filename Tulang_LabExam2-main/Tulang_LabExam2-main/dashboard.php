<?php
// ============================================
// SECURE DASHBOARD
// Fixes: Access control, session timeout,
// XSS output escaping, prepared statements
// ============================================

// Secure session cookie settings (MUST be before session_start)
ini_set('session.cookie_httponly', 1);
ini_set('session.use_only_cookies', 1);

session_start();

include("db.php");
include("csrf.php");

// --- FIX: Access Control - Redirect if not logged in ---
if (!isset($_SESSION['user']) || !isset($_SESSION['user_id'])) {
    header("Location: login.php");
    exit(); // FIX: exit() after redirect
}

// --- FIX: Session Timeout (30 minutes) ---
$timeout = 1800;
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > $timeout) {
    session_unset();
    session_destroy();
    header("Location: login.php?timeout=1");
    exit();
}
$_SESSION['last_activity'] = time();

// --- Handle Archive (POST method with CSRF, admin only) ---
$msg = "";
if (isset($_POST['archive_student'])) {
    if (!validate_csrf_token($_POST['csrf_token'] ?? '')) {
        $msg = "Invalid request.";
    } elseif ($_SESSION['role'] !== 'admin') {
        $msg = "Access denied. Admin only.";
    } else {
        $archive_id = intval($_POST['student_id'] ?? 0);
        if ($archive_id > 0) {
            // --- Begin Transaction ---
            $conn->begin_transaction();

            try {
                // 1. Select the student to be archived
                $select_stmt = $conn->prepare("SELECT * FROM students WHERE id = ?");
                $select_stmt->bind_param("i", $archive_id);
                $select_stmt->execute();
                $student_to_archive = $select_stmt->get_result()->fetch_assoc();
                $select_stmt->close();

                if ($student_to_archive) {
                    // 2. Insert into archived_students table
                    $insert_stmt = $conn->prepare("INSERT INTO archived_students (student_id, fullname, email, course_id, archived_by) VALUES (?, ?, ?, ?, ?)");
                    $insert_stmt->bind_param(
                        "sssis",
                        $student_to_archive['student_id'],
                        $student_to_archive['fullname'],
                        $student_to_archive['email'],
                        $student_to_archive['course_id'],
                        $_SESSION['user_id']
                    );
                    $insert_stmt->execute();
                    $insert_stmt->close();

                    // 3. Delete from students table
                    $del_stmt = $conn->prepare("DELETE FROM students WHERE id = ?");
                    $del_stmt->bind_param("i", $archive_id);
                    $del_stmt->execute();
                    $del_stmt->close();

                    // --- Commit Transaction ---
                    $conn->commit();
                    $msg = "Student archived successfully.";
                } else {
                    $conn->rollback();
                    $msg = "Student not found.";
                }
            } catch (mysqli_sql_exception $exception) {
                $conn->rollback();
                $msg = "Error archiving student: " . $exception->getMessage();
            }
        }
    }
    unset($_SESSION['csrf_token']);
}

// --- NEW: Fetch statistics ---
$total_students_res = $conn->query("SELECT COUNT(*) as count FROM students");
$total_students = $total_students_res->fetch_assoc()['count'];

$archived_students_res = $conn->query("SELECT COUNT(*) as count FROM archived_students");
$archived_students = $archived_students_res->fetch_assoc()['count'];

$total_users_res = $conn->query("SELECT COUNT(*) as count FROM users");
$total_users = $total_users_res->fetch_assoc()['count'];

?>

<!DOCTYPE html>
<html>
<head>
    <title>Dashboard</title>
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
        <div class="top-bar-nav">
            <div class="nav-links">
                <?php if ($_SESSION['role'] === 'admin'): ?>
                    <a href="add_student.php">Add Student</a>
                    <a href="archived_students.php">Archived Students</a>
                    <a href="backup.php">Backup</a>
                <?php endif; ?>
            </div>
            <div class="settings-menu">
                <img src="https://img.icons8.com/ios-glyphs/30/000000/settings.png" alt="Settings" class="settings-icon">
                <div class="settings-dropdown">
                    <?php if ($_SESSION['role'] === 'admin'): ?>
                        <a href="audit_logs.php">Audit Logs</a>
                    <?php endif; ?>
                    <a href="logout.php" class="btn-logout">Logout</a>
                </div>
            </div>
        </div>
    </div>

    <?php if (!empty($msg)): ?>
        <p class="success"><?php echo htmlspecialchars($msg, ENT_QUOTES, 'UTF-8'); ?></p>
    <?php endif; ?>

    <!-- NEW: Stats Section -->
    <div class="stats-container">
        <div class="stat-box">
            <h4>Total Students</h4>
            <p><?php echo $total_students; ?></p>
        </div>
        <div class="stat-box">
            <h4>Archived Students</h4>
            <p><?php echo $archived_students; ?></p>
        </div>
        <div class="stat-box">
            <h4>Registered Users</h4>
            <p><?php echo $total_users; ?></p>
        </div>
    </div>

    <div class="card">
    <h3>Student List</h3>

    <div class="table-wrapper">
    <table>
    <tr>
        <th>ID</th>
        <th>Student ID</th>
        <th>Full Name</th>
        <th>Email</th>
        <th>Course</th>
        <th>Course Description</th>
        <?php if ($_SESSION['role'] === 'admin'): ?>
            <th>Action</th>
        <?php endif; ?>
    </tr>

    <?php
    // --- FIX: Use JOIN for normalized data (courses table) ---
    $query = "SELECT s.id, s.student_id, s.fullname, s.email, 
                     c.course_code, c.course_description
              FROM students s
              LEFT JOIN courses c ON s.course_id = c.id
              ORDER BY s.id ASC";
    $result = $conn->query($query);

    if ($result && $result->num_rows > 0):
        while ($row = $result->fetch_assoc()):
    ?>
    <tr>
        <!-- FIX: All output escaped with htmlspecialchars -->
        <td><?php echo intval($row['id']); ?></td>
        <td><?php echo htmlspecialchars($row['student_id'], ENT_QUOTES, 'UTF-8'); ?></td>
        <td><?php echo htmlspecialchars($row['fullname'], ENT_QUOTES, 'UTF-8'); ?></td>
        <td><?php echo htmlspecialchars($row['email'], ENT_QUOTES, 'UTF-8'); ?></td>
        <td><?php echo htmlspecialchars($row['course_code'] ?? 'N/A', ENT_QUOTES, 'UTF-8'); ?></td>
        <td><?php echo htmlspecialchars($row['course_description'] ?? 'N/A', ENT_QUOTES, 'UTF-8'); ?></td>
        <?php if ($_SESSION['role'] === 'admin'): ?>
            <td>
                <!-- FIX: Archive via POST with CSRF -->
                <form method="POST" style="display:inline;" onsubmit="return confirm('Are you sure you want to archive this student?');">
                    <?php csrf_input(); ?>
                    <input type="hidden" name="student_id" value="<?php echo intval($row['id']); ?>">
                    <button type="submit" name="archive_student" class="btn-delete">Archive</button>
                </form>
            </td>
        <?php endif; ?>
    </tr>
    <?php
        endwhile;
    else:
    ?>
    <tr><td colspan="7" class="no-data">No students found.</td></tr>
    <?php endif; ?>

    </table>
    </div>
    </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', function() {
    const settingsIcon = document.querySelector('.settings-icon');
    const settingsDropdown = document.querySelector('.settings-dropdown');

    settingsIcon.addEventListener('click', function(event) {
        event.stopPropagation(); // Prevent the click from bubbling up to the window
        settingsDropdown.classList.toggle('show');
    });

    // Close the dropdown if the user clicks outside of it
    window.addEventListener('click', function(event) {
        if (!settingsIcon.contains(event.target) && !settingsDropdown.contains(event.target)) {
            if (settingsDropdown.classList.contains('show')) {
                settingsDropdown.classList.remove('show');
            }
        }
    });
});
</script>

</body>
</html>
