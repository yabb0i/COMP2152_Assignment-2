import socket
import threading
import sqlite3
import os
import platform
import datetime

print(f"Python Version: {platform.python_version()}")
print(f"Operating System: {os.name}")

"""
Author: Clein Ecoy
Assignment: #2
Description: Port Scanner — A tool that scans a target machine for open network ports
"""

# TODO: Import the required modules (Step ii)
# * socket, threading, sqlite3, os, platform, datetime # done
# TODO: Print Python version and OS name (Step iii) # done
# TODO: Create the common_ports dictionary (Step iv)
# Add a 1-line comment above it explaining what it stores 

# The dictionary stores ports and their corresponding common services during a port scan
common_ports = { #
21: "FTP",
22: "SSH",
23: "Telnet",
25: "SMTP",
53: "DNS",
80: "HTTP",
110: "POP3",
143: "IMAP",
443: "HTTPS",
3306: "MySQL",
3389: "RDP",
8080: "HTTP-Alt"
}
 
#============================================================
# TODO: Create the NetworkTool parent class (Step v)
# - Constructor: takes target, stores as private self.__target
# - @property getter for target
# - @target.setter with empty string validation
# - Destructor: prints "NetworkTool instance destroyed"

#class for network tools, stores target and handles validation
class NetworkTool:
    def __init__(self, target):
        self.__target = target
        self.target = target  #will use setter validation

    # Q3: What is the benefit of using @property and @target.setter?
# Using @property and @target.setter lets us control how the target value is accessed and changed. 
# This helps prevent bad values like empty string from being set. 
# It can also keep everything organized by handling validation in one place.
    @property 
    def target(self):
        return self.__target

    @target.setter
    def target(self, value):
        if value != "":
            self.__target = value
        else:
            print("Error: Target cannot be empty")

    def __del__(self):
        print("NetworkTool instance destroyed")


# Q1: How does PortScanner reuse code from NetworkTool?
# TODO: # PortScanner reuses code from NetworkTool by inheriting from it instead of starting from scratch
# it means it can also use the target variable and its getter and setter without rewriting them.

# TODO: Create the PortScanner child class that inherits from NetworkTool (Step vi)
# - Constructor: call super().__init__(target), initialize self.scan_results = [], self.lock = threading.Lock()
# - Destructor: print "PortScanner instance destroyed", call super().__del__()

#inherits from NetworkTool to reuse target handling and adds port scanning functionality
class PortScanner(NetworkTool): 
    def __init__(self, target):
        super().__init__(target)
        self.scan_results = []
        self.lock = threading.Lock()

    def __del__(self):
        print("PortScanner instance destroyed")
        super().__del__()

# - scan_port(self, port):
#     Q4: What would happen without try-except here?
#     TODO: Without the try-except block the program could crash if it tries to scan a port on a machine that isn't reachable 
# This would stop the entire scan and no more ports would be checked
# Try-expect allows the program to handle errors and continue scanning the rest of the ports    
#scans a single port and updates scan_results with status and service name
    def scan_port(self, port): 
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM) #creates a TCP socket for IPv4 then sets a timeout of 1s for connection attempt
            sock.settimeout(1) 
            result = sock.connect_ex((self.target, port)) #returns 0 if connections is successful, else returns error code
    
            if result == 0:
                status = "Open"
            else:
                status = "Closed"
            service_name = common_ports.get(port, "Unknown") #looks up service name from common_ports dictionary, defaults to "Unknown" if port not found
    
            #acquires lock to safely update shared scan_results list
            self.lock.acquire() 
            try:
                self.scan_results.append((port, status, service_name))
            finally:
                self.lock.release()
    
        #catches any socket errors that occur during scanning and prints an error message
        except socket.error as e: 
            print(f"Error scanning port {port}: {e}")
    
        #closes socket if successful or errors throws 
        finally: 
            if sock is not None:
                sock.close()  


#     - try-except with socket operations
#     - Create socket, set timeout, connect_ex
#     - Determine Open/Closed status
#     - Look up service name from common_ports (use "Unknown" if not found)
#     - Acquire lock, append (port, status, service_name) tuple, release lock
#     - Close socket in finally block
#     - Catch socket.error, print error message

#Scans and tries to connect to a port to see if it's open or closed and saves the results
    def scan_port(self, port): 
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM) #creates a TCP socket for IPv4 then sets a timeout of 1s for connection attempt
            sock.settimeout(1)
            result = sock.connect_ex((self.target, port)) #returns 0 if connections is successful, else returns error code

            if result == 0:
                status = "Open"
            else:
                status = "Closed"
            service_name = common_ports.get(port, "Unknown")


            self.lock.acquire()
            try:
                self.scan_results.append((port, status, service_name))
            finally:
                self.lock.release()

    #prints error message if socket errors occur during scanning
        except socket.error as e:
            print(f"Error scanning port {port}: {e}") 

    #closes socket if successful or error throws
        finally:
            if sock is not None:
                sock.close() 

#     - get_open_ports(self):
#     - Use list comprehension to return only "Open" results

#filtersa and retrurns only open ports
    def get_open_ports(self):
        return [result for result in self.scan_results if result[1] == "Open"]


#     Q2: Why do we use threading instead of scanning one port at a time?
#     Threading lets the program scan multiple ports at the same time instead of one by one
#     if we scanned 104 ports without threads, it would take a long time because each scan then would wait for a timeout before moving to the next port.
#     Using threads makes the scanning process much faster and more efficient.

#     - scan_range(self, start_port, end_port):
#     - Create threads list
#     - Create Thread for each port targeting scan_port
#     - Start all threads (one loop)
#     - Join all threads (separate loop)

#creates threads so multiple ports can be scanned at the same time
    def scan_range(self, start_port, end_port):
        threads = []

        for port in range(start_port, end_port + 1):
            thread = threading.Thread(target=self.scan_port, args=(port,))
            threads.append(thread)

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join()
#====================================================================================

# TODO: Create save_results(target, results) function (Step vii)
# - Connect to scan_history.db
# - CREATE TABLE IF NOT EXISTS scans (id, target, port, status, service, scan_date)
# - INSERT each result with datetime.datetime.now()
# - Commit, close
# - Wrap in try-except for sqlite3.Error

#stores scaned results in a database with a timestamp
def save_results(target, results):
        try:
            conn = sqlite3.connect("scan_history.db")
            cursor = conn.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT,
                port INTEGER,
                status TEXT,
                service TEXT,
                scan_date TEXT
            )
        """ )

            for port, status, service in results:
                cursor.execute("""
                INSERT INTO scans (target, port, status, service, scan_date)
                VALUES (?, ?, ?, ?, ?)
            """, (target, port, status, service, str(datetime.datetime.now())))

            conn.commit()
            conn.close()

        except sqlite3.Error as e:
            print(f"Database error: {e}")
#=============================================================================

# TODO: Create load_past_scans() function (Step viii)
# - Connect to scan_history.db
# - SELECT all from scans
# - Print each row in readable format
# - Handle missing table/db: print "No past scans found."
# - Close connection

#loads and displays past scan results from the database
def load_past_scans():
        try:
            conn = sqlite3.connect("scan_history.db") #opens db, creates if not exist
            cursor = conn.cursor() 
            cursor.execute("SELECT target, port, status, service, scan_date FROM scans") #opens in order of columns in db
            rows = cursor.fetchall()
            if not rows: # If there are no rows, it means there are no past scans 
                print("No past scans found.")
            else:  # prints rows
                for row in rows:
                    target, port, status, service, scan_date = row
                    print(f"[{scan_date}] {target} : Port {port} ({service}) - {status}")
            conn.close()
        except sqlite3.Error: #checks if exists, pritns error if not
            print("No past scans found.") 
#=============================================================================

# ============================================================
# MAIN PROGRAM
# ============================================================
# TODO: Get user input with try-except (Step ix)
    # - Target IP (default "127.0.0.1" if empty)
    # - Start port (1-1024)
    # - End port (1-1024, >= start port)
    # - Catch ValueError: "Invalid input. Please enter a valid integer."
    # - Range check: "Port must be between 1 and 1024."

# asks user for target ip address. if blank, default is localhost
if __name__ == "__main__":
    target = input("Enter target IP address: ").strip()

#goes to localhost
    if target == "":
            target = "127.0.0.1"

# Start port
    while True:
        try:
                start_port = int(input("Enter starting port number (1-1024): ")) #converts input to int, if fails, goes to except block
                if 1 <= start_port <= 1024:
                    break
                else:
                    print("Port must be between 1 and 1024.") #checks if port is valid range. if not, prints error and loops again
        except ValueError:
                print("Invalid input. Please enter a valid integer.")

    # End port
    while True:
            try:
                end_port = int(input("Enter ending port number (1-1024): ")) #converts input to int, if fails, goes to except block
                if end_port < start_port:
                    print("End port must be greater than or equal to start port.") 
                elif 1 <= end_port <= 1024:                                  #checks if port is valid range. if not, prints error and loops again
                    break
                else:
                    print("Port must be between 1 and 1024.")
            except ValueError:
                print("Invalid input. Please enter a valid integer.")

#-----------------------------------------------------------------------------------------------

    # TODO: After valid input (Step x)
    # - Create PortScanner object
    # - Print "Scanning {target} from port {start} to {end}..."
    # - Call scan_range()
    # - Call get_open_ports() and print results
    # - Print total open ports found
    # - Call save_results()
    # - Ask "Would you like to see past scan history? (yes/no): "
    # - If "yes", call load_past_scans()

    #creates PortScanner object with target ip address
    scanner = PortScanner(target) 
    
    print(f"Scanning {target} from port {start_port} to {end_port}...") #prints the target and port range being scanned
    scanner.scan_range(start_port, end_port) #calls scan_range to start scanning the specified port
    
    open_ports = scanner.get_open_ports() #gets list of open ports from scan
    
    print(f"\n--- Scan Results for {target} ---") #prints header for results
    for port, status, service in open_ports: #prints each open port with its status and service name
            print(f"Port {port}: {status} ({service})")
    print("------")
    print(f"Total open ports found: {len(open_ports)}") #prints total number of open ports found
    
    save_results(target, scanner.scan_results)
    
    choice = input("Would you like to see past scan history? (yes/no): ").strip().lower() #asks user if they want to see past scan history in lowercase
    if choice == "yes":
        load_past_scans() #calls function to load and print past scans from database
#-----------------------------------------------------------------------------------------------

# Q5: New Feature Proposal
# TODO: # One feature I would add is a system that assigns a risk level to each open port
# This would help identify which ports are more likely to be security risks
# since some ports are more commonly targeted than others.
# I would use a nested if-statement to check each port and assign a risk level before printing a final report

# Diagram: See diagram_101272304.drawio.png in the repository root