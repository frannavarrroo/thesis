CREATE DATABASE IF NOT EXISTS negative;
CREATE USER IF NOT EXISTS 'negative'@'%' IDENTIFIED BY 'negative';
GRANT SELECT ON negative.* TO 'negative'@'%';
USE negative;
CREATE TABLE search_engine (
  id INT PRIMARY KEY AUTO_INCREMENT,
  title VARCHAR(255),
  link VARCHAR(255),
  description TEXT
);
INSERT INTO search_engine (title, link, description)
VALUES ('Safe result', '/safe', 'No vulnerability is present.');
