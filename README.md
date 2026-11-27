# CyberSecProject
3rd Sem Cyber Security Project to tackle SSH brute-force attacks , initially checking logs and parsing automatically to investigation and creating preventative measures
Set up a virtual environment with Kali linux as attacker and metaspolitable as vulnerable server 
use hydra to inflict ssh brute-force attacks on metasploitable ip address
check /var/log/auth.log to confirm that there have been login attempts from attacker ip
use a python script to automatically parse above logs and generate a readable report 
