#!/bin/bash

################################################################################################
# Check if running as root
################################################################################################
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit
fi

################################################################################################
# Change directory to script location & get absolute path
################################################################################################
script_dir=$(dirname "$0")
cd "$script_dir"

script_dir=$(pwd)

################################################################################################
# Install needed tools
################################################################################################
apt update
apt install -y openssh-server docker.io docker-compose ufw htop btop cron python3-venv sudo
systemctl enable sshd
systemctl start sshd

################################################################################################
# Configure firewall
################################################################################################
# SSH for management purposes
ufw allow 22/tcp   # SSH access for management purposes

# Velociraptor
ufw allow 8000/tcp # Velociraptor client-server communication
ufw allow 8001/tcp # Velociraptor client-server communication
ufw allow 8889/tcp # Velociraptor web interface

# GVM
ufw allow 2222/tcp # GVM SSH
ufw allow 9392/tcp # GVM web interface

# ELK Stack
ufw allow 5601/tcp # Kibana
ufw allow 9200/tcp # Elasticsearch
ufw allow 5141/udp # Syslog input for pfSense
ufw allow 5142/udp # Syslog input for stack messages (scripts, backup)
ufw allow 5142/tcp # Syslog input for stack messages (scripts, backup)
ufw allow 5143/udp # Syslog input for APs / switches (Omada or Cisco)
ufw allow 514/udp  # Syslog input for APs / switches that can only send to the standard port (-> 5143)
ufw allow 2055/udp # NetFlow input for pfSense softflowd
ufw allow 5044/tcp # Beats input (Logstash)
ufw allow 8220/tcp # Fleet Server (Elastic Agents)

# UrBackup
ufw allow 35621/tcp
ufw allow 35622/tcp
ufw allow 35623/tcp
ufw allow 35622/udp

ufw enable
ufw status

################################################################################################
# Allow first user to run sudo
################################################################################################
usermod -aG sudo "$(id -nu 1000)"
echo '#1000 ALL=(ALL:ALL) ALL' > /etc/sudoers.d/uid1000
chmod 440 /etc/sudoers.d/uid1000

################################################################################################
# Add user to docker group
################################################################################################
getent group docker || groupadd docker
read -p "Enter the username to add to the docker group: " USER_NAME
usermod -aG docker $USER_NAME

################################################################################################
# Setup venv
################################################################################################
python3 -m venv stack_venv

################################################################################################
# Run the setup script of each component
################################################################################################

