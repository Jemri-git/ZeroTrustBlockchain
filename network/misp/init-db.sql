-- Seconde base (Hôpital) sur le même serveur : MariaDB ne crée d'office que celle de la Banque.
CREATE DATABASE IF NOT EXISTS misp_hospital;
GRANT ALL PRIVILEGES ON misp_hospital.* TO 'misp'@'%';
