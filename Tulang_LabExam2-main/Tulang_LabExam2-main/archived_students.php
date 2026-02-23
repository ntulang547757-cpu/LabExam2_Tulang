<?php
// ============================================
// ARCHIVED STUDENTS PAGE
// ============================================

// Secure session cookie settings
ini_set('session.cookie_httponly', 1);
ini_set('session.use_only_cookies', 1);

session_start();

include("db.php");
include("csrf.php");

// --- Access Control - Redirect if not logged in ---
if (!isset($_SESSION['user']) || !isset($_SESSION['user_id'])) {
    header("Location: login.php");
    exit();
}

// --- Admin Only ---
if ($_SESSION['role'] !== 'admin') {
    header("Location: dashboard.php");
    exit();
}

// --- Handle Unarchive ---
$msg = "";
if (isset($_POST['unarchive_student'])) {
    if (!validate_csrf_token($_POST['csrf_token'] ?? '')) {
        $msg = "Invalid request.";
    } else {
        $unarchive_id = intval($_POST['student_id'] ?? 0);
        if ($unarchive_id > 0) {
            // --- Begin Transaction ---
            $conn->begin_transaction();
            try {
                // 1. Select the student to be unarchived
                $select_stmt = $conn->prepare("SELECT * FROM archived_students WHERE id = ?");
                $select_stmt->bind_param("i", $unarchive_id);
                $select_stmt->execute();
                $student_to_unarchive = $select_stmt->get_result()->fetch_assoc();
                $select_stmt->close();

                if ($student_to_unarchive) {
                    // 2. Insert back into students table
                    $insert_stmt = $conn->prepare("INSERT INTO students (student_id, fullname, email, course_id, created_by) VALUES (?, ?, ?, ?, ?)");
                    $insert_stmt->bind_param(
                        "sssis",
                        $student_to_unarchive['student_id'],
                        $student_to_unarchive['fullname'],
                        $student_to_unarchive['email'],
                        $student_to_unarchive['course_id'],
                        $student_to_unarchive['archived_by']
                    );
                    $insert_stmt->execute();
                    $insert_stmt->close();

                    // 3. Delete from archived_students table
                    $del_stmt = $conn->prepare("DELETE FROM archived_students WHERE id = ?");
                    $del_stmt->bind_param("i", $unarchive_id);
                    $del_stmt->execute();
                    $del_stmt->close();

                    // --- Commit Transaction ---
                    $conn->commit();
                    $msg = "Student unarchived successfully.";
                } else {
                    $conn->rollback();
                    $msg = "Archived student not found.";
                }
            } catch (mysqli_sql_exception $exception) {
                $conn->rollback();
                $msg = "Error unarchiving student: " . $exception->getMessage();
            }
        }
    }
    unset($_SESSION['csrf_token']);
}

?>

<!DOCTYPE html>
<html>
<head>
    <title>Archived Students</title>
    <link rel="stylesheet" href="style.css?v=1.1">
</head>
<body>

<div class="container-wide">

    <div class="top-bar">
        <div>
            <h2>Archived Students
                <span class="role-badge"><?php echo htmlspecialchars($_SESSION['role'], ENT_QUOTES, 'UTF-8'); ?></span>
            </h2>
        </div>
        <div class="nav-links">
            <a href="dashboard.php">Return</a>
        </div>
    </div>

    <?php if (!empty($msg)): ?>
        <p class="success"><?php echo htmlspecialchars($msg, ENT_QUOTES, 'UTF-8'); ?></p>
    <?php endif; ?>

    <div class="card">
    <h3>Archived Student List</h3>

    <div class="table-wrapper">
    <table>
    <tr>
        <th>ID</th>
        <th>Student ID</th>
        <th>Full Name</th>
        <th>Email</th>
        <th>Course</th>
        <th>Archived At</th>
        <th>Action</th>
    </tr>

    <?php
    // --- Use JOIN for normalized data (courses table) ---
    $query = "SELECT s.id, s.student_id, s.fullname, s.email, s.archived_at,
                     c.course_code
              FROM archived_students s
              LEFT JOIN courses c ON s.course_id = c.id
              ORDER BY s.archived_at DESC";
    $result = $conn->query($query);

    if ($result && $result->num_rows > 0):
        while ($row = $result->fetch_assoc()):
    ?>
    <tr>
        <!-- All output escaped with htmlspecialchars -->
        <td><?php echo intval($row['id']); ?></td>
        <td><?php echo htmlspecialchars($row['student_id'], ENT_QUOTES, 'UTF-8'); ?></td>
        <td><?php echo htmlspecialchars($row['fullname'], ENT_QUOTES, 'UTF-8'); ?></td>
        <td><?php echo htmlspecialchars($row['email'], ENT_QUOTES, 'UTF-8'); ?></td>
        <td><?php echo htmlspecialchars($row['course_code'] ?? 'N/A', ENT_QUOTES, 'UTF-8'); ?></td>
        <td><?php echo htmlspecialchars($row['archived_at'], ENT_QUOTES, 'UTF-8'); ?></td>
        <td>
            <form method="POST" style="display:inline;" onsubmit="return confirm('Are you sure you want to unarchive this student?');">
                <?php csrf_input(); ?>
                <input type="hidden" name="student_id" value="<?php echo intval($row['id']); ?>">
                <button type="submit" name="unarchive_student" class="btn-delete">Unarchive</button>
            </form>
        </td>
    </tr>
    <?php
        endwhile;
    else:
    ?>
    <tr><td colspan="7" class="no-data">No archived students found.</td></tr>
    <?php endif; ?>

    </table>
    </div>
    </div>
</div>

</body>
</html>
