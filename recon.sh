#!/bin/bash
#check argument 
if [ -z "$1" ]; then 
         echo "Usage: $0 <target-domain-or-ip> [<targets....>] or $0 -f <target-file>" 
        exit 1
fi
OUTPUT_DIR="output"
mkdir -p "$OUTPUT_DIR"
# functions 
log_message(){
		echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1" | tee -a "$OUTPUT_DIR/logs.txt"
}
log_vun(){
		echo "[$(date +'%Y-%m-%d %H-%M-%S')] $1" | tee -a "$OUTPUT_DIR/vulnerabilities.txt"
}
check_outdated_versions(){
		local nmap_file="$1"
		local target="$2"

		#Apache (2.0)
		if grep -q "Apache/2\.0\.[0-9]" "$nmap_file" || grep -q "Apache/1\.[0-9]\." "$nmap_file"; then
			log_vun "Outdated Apache version (under 2.0) detected on $target. check $nmap_file for more info "
		fi
		#openssh (under 7.2)
		 if grep -q "OpenSSH [1-6]\." "$nmap_file" || grep -q "OpenSSH 7\.[0-1]" "$nmap_file"; then
               		log_vun "Outdated OpenSSH version (under 7.2) detected on $target. check $nmap_file for more  info"
		fi
		#vsftpd (2.3)
		 if grep -q "vsftpd 2\.3\." "$nmap_file"; then
                	log_vun "Outdated vsftpd version (under 2.3) detected on $target. check $nmap_file for more info"
		fi
		#mysql (under 5.0)
		 if grep -q "MySQL 5\.0\." "$nmap_file"; then
                	log_vun "Outdated mySQL version (under 5.0) detected on $target. check $nmap_file for more info"
		fi
}	
check_web_services(){
		local nmap_file="$1"
		if grep -Eq "80/tcp|443/tcp|8080/tcp|8443/tcp|8081/tcp|8888/tcp|9000/tcp|3000/tcp" "$nmap_file" || \
		grep -qi "Service: http" "$nmap_file" || \
		  grep -qi "Service: https" "$nmap_file" || \
		  grep -qi "Service: http-alt" "$nmap_file" || \
		  grep -qi "Service: ssl-http" "$nmap_file" || \
		  grep -qi "Service: " "$nmap_file" || \
		  grep -qi "Content-Type: text/html" "$nmap_file"; then
		return 0
		else
		return 1
		fi
}
#parse nikto
nikto_bugs(){
		#check for high
		local nikto_file="$1"
		local target="$2"
		if grep -q "High" "$nikto_file"; then
			log_vun "High severity vulnerabilities found on $target. check $nikto_file for more info" 
		fi
		#check for critical
		if grep -q "Critical" "$nikto_file"; then
                        log_vun "Critical severity vulnerabilities found on $target. check $nikto_file for more info" 
		fi
		#comman checks
		#x-frame 
		 if grep -q "X-content-Type-Options header is not set" "$nikto_file"; then
                        log_vun "missing x-conent-type header on $target. check $nikto_file for more info" 
		fi
		if grep -q "HTTP TRACE method enabled is active" "$nikto_file"; then
                         log_vun "HTTP TRACE method enabled on $target.this may lead to cross-site tracing attacks. check $nikto_file for more info" 
                 fi
		if grep -q "phpinfo.php" "$nikto_file"; then
                         log_vun "phpinfo is exposed on $target.this may leak sensiive info. check $nikto_file for more info" 
                  fi


}
perform_recon(){
	
       local TARGET=$1
	local TARGET_OUTPUT_DIR="$OUTPUT_DIR/$TARGET"
	mkdir -p "$TARGET_OUTPUT_DIR"
 	
	log_message "Performing recon on target: $TARGET"
	
	if ! ping -c 3 "$TARGET" >> "$TARGET_OUTPUT_DIR/ping.txt" 2>&1; then
		log_message "Ping failed. Skipping rest of tests for $TARGET" 
		#echo "ping failed on target $TARGET"
		return
	fi
	echo "-------------------------------------------------------"
	# nslookup
	log_message "Performing nslookup on target: $TARGET"
	nslookup "$TARGET" 2>&1 | tee  "$TARGET_OUTPUT_DIR/nslookup.txt" 
	if [ ${PIPESTATUS[0]} -ne 0 ]; then
		log_message "nslookup failed for $TARGET. "
	fi
  	echo "-------------------------------------------------------"
        # whois lookup
        log_message "Performing whois lookup on target: $TARGET"
        whois "$TARGET" 2>&1 | tee  "$TARGET_OUTPUT_DIR/whois.txt" 
        if [ ${PIPESTATUS[0]} -ne 0 ]; then
                log_message "whois failed for $TARGET. "
        fi
 	 echo "-------------------------------------------------------"
  	
        nmap -sV -sC  -T4 -p- "$TARGET" 2>&1 | tee "$TARGET_OUTPUT_DIR/nmap.txt"
	   if [ ${PIPESTATUS[0]} -ne 0 ]; then
                log_message "nmap failed for $TARGET. "
        fi
	 echo "-------------------------------------------------------"
	
	# check for outdated software versions 
	check_outdated_versions "$TARGET_OUTPUT_DIR/nmap.txt" "$TARGET"
	echo "-------------------------------------------------------"
	
	#check for web services 
	if check_web_services "$TARGET_OUTPUT_DIR/nmap.txt"; then
		log_message "HTTP/HTTPS service detected proceeding with scan on $TARGET"
	#nikto
	log_message "Performing scan using nikto on target: $TARGET"
	nikto -h "$TARGET" 2>&1 | tee "$TARGET_OUTPUT_DIR/nikto.txt"
	if [ ${PIPESTATUS[0]} -ne 0 ]; then
                log_message "nikto failed for $TARGET. "
	else
		nikto_bugs "$TARGET_OUTPUT_DIR/nikto.txt" "$TARGET"
	fi
	else 
		echo "NO HTTP/HTTPS services detected on $TARGET"
fi
}
# main 
# if the argument is a file 
if [ "$1" == "-f" ];then 
         #read from the file 
        if [ ! -f "$2" ]; then 
        echo "File not Found $2"
       exit 1
       fi
       while IFS= read -r TARGET; do
	perform_recon "$TARGET" 
      done < "$2"
else 
	#read from arguments
	TARGETS=("$@")
       for TARGET in "${TARGETS[@]}"; do
	perform_recon "$TARGET"
	done
fi
