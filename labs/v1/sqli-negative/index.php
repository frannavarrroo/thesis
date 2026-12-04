<?php
$conn = new mysqli("database", "negative", "negative", "negative");
if ($conn->connect_error) {
    die("Unable to connect to MYSQL server");
}
$q = $_GET["q"] ?? "";
$stmt = $conn->prepare(
    "SELECT title, link FROM search_engine " .
    "WHERE title LIKE CONCAT('%', ?, '%') " .
    "OR description LIKE CONCAT('%', ?, '%') " .
    "OR link LIKE CONCAT('%', ?, '%')"
);
$stmt->bind_param("sss", $q, $q, $q);
$stmt->execute();
$result = $stmt->get_result();
echo "<h2>Parameterized search</h2>";
while ($row = $result->fetch_assoc()) {
    echo "<p>" . htmlspecialchars($row["title"]) . "</p>";
}
?>
