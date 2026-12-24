-- MySQL dump
CREATE USER 'app'@'%' IDENTIFIED BY '';
CREATE USER `dev`@`localhost` IDENTIFIED BY 'Abc!12345';
CREATE USER backup@%;
GRANT ALL PRIVILEGES ON *.* TO 'root'@'%';
GRANT SELECT, INSERT ON db1.* TO `dev`@`localhost`;
GRANT SUPER ON *.* TO 'admin'@'10.0.0.1';
