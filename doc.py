import os
import socket
import sys
import threading
import time
from sympy import isprime
from display import Display,  MAX_DELAY_TIME, GROUP_KEY_INIT, DISCONNECT_SUCCESS_MESSAGE, SESSION_TOKEN_SUCCESS_MESSAGE, KEY_VERIFICATION, BLOCKED_TIME_THRESHOLD, SESSION_VALIDITY, GROUP_KEY , SIGNATURE_VALID_MESSAGE , SIGNATURE_INVALID_MESSAGE
from elGamal import ElGamalAlgo, AESEnc, MinHeapMap


class DoctorServer:
    def __init__(self, info_file):
        self.parse_doctor_details(info_file)
        self.elgamal = ElGamalAlgo()
        self.p, self.g =  self.elgamal.generate_primes()
        self.x_doctor, self.y_doctor = self.elgamal.generate_keys(self.p,self.g)
        self.utils = Display()
        self.aes = AESEnc()
        self.mheap = MinHeapMap()       # Store session time per patient
        self.active_connections = []    # Store active connections
        self.pat_conn_map = {}          # Store patient connection mapped with id:port
        self.patient_public_keys = {}   # Store patient public keys mapped with id:port of connections
        self.patient_SKGWN = {}         # Store patient SkGwn session keys
        self.block_list ={}             # Store blocked connections
        self.gwn_group_session_key = GROUP_KEY_INIT  # Store group session key (latest)
        self.BlOCKED_TIME = BLOCKED_TIME_THRESHOLD          # Limit for blocked time
        self.session_validity_time = SESSION_VALIDITY # Limit for session validity time

    def parse_doctor_details(self, tracker_info_file):
        """
        Parse tracker details from configuration file.
        """
        lines = []
        with open(tracker_info_file, "r") as fp:
            lines = fp.readlines()

        self.doctor_ip = lines[0].strip()
        self.doctor_port = int(lines[1].strip())
        
    def sent_to_patient(self,enc_message, conn):
        try:
            conn.send(enc_message.encode())
            # print(f"Message Sent to [{conn.getpeername()[0]}:{conn.getpeername()[1]}]")
            
        # If sending fails, remove the connection
        except Exception as e:
            if conn in self.active_connections:
                self.active_connections.remove(conn)
                self.patient_public_keys.pop(f"{conn.getpeername()[0]}:{conn.getpeername()[1]}")
                self.pat_conn_map.pop(f"{conn.getpeername()[0]}:{conn.getpeername()[1]}")
                self.patient_SKGWN.pop(f"{conn.getpeername()[0]}:{conn.getpeername()[1]}")
                self.construct_group_session_key()

    def broadcast_message(self, message, is_broadcast=True, connection=None):
        """Broadcasts a message to all connected patients."""
        # Make a copy of the list to avoid modification during iteration
        connections = self.active_connections.copy()
        if not connections:
            self.utils.print_color('R')
            print("No patients connected")
            self.utils.reset_color()
            return
        
        #encrypt message here and send enc_message
        enc_message = self.aes.encrypt(message, str(self.gwn_group_session_key))
        self.utils.show_opcode40()
        enc_message = f"Broadcast:{enc_message}"
        
        if not is_broadcast :
            self.utils.print_color('R')
            print("closing connection", connection)
            self.utils.reset_color()

            self.sent_to_patient(enc_message, connection)
        else :
            for conn in connections:
                self.sent_to_patient(enc_message, conn)
        
    def handle_doctor_input(self):
        """Handles doctor's inputs to be sent to all patients."""
        while True:
            try:
                message = input().strip()  
                if message:
                    self.broadcast_message(message)
                    if message == "quit" or message == "exit": 
                        self.handle_doctor_quit()
                
            except Exception as e:
                self.utils.print_color('R')
                print(f"Error sending message: {e}")
                self.utils.reset_color()
                time.sleep(1)
                
    def hand_signature_auth(self, conn, addr, pat_map_key) :
        conn.send("Hello from doctor!!".encode())
        message = conn.recv(1024).decode()
        message, r, s = message.split(",")
        r, s = map(int, [r, s])  # Convert r and s to integers
        Ts1,RNi, message, c1, c2, isIdValid = self.elgamal.split_signature_content(message, int(self.doctor_port))
        
        if(not isIdValid) :
            self.utils.print_color('R')
            self.utils.print_error("Id invalid discard the msg") #TODO add the exit condition here
            self.utils.reset_color()
        if ((int(time.time()) - Ts1) > MAX_DELAY_TIME): #TODO add the exit condition here
            self.utils.print_color('R')
            self.utils.print_error("Your request to connect with Doctor is discarded as it exceeded max allowed delay")
            self.utils.reset_color()
        valid = self.elgamal.verify_signature(self.p, self.g, self.patient_public_keys[pat_map_key], message, r, s)
        if(not valid) :
            self.utils.print_color('R')
            self.utils.print_error(SIGNATURE_INVALID_MESSAGE.decode()) 
            self.utils.reset_color()
            conn.send("Discarded!".encode())
            self.utils.print_color('R')
            print(f"Patient [{addr[0]}:{addr[1]}] disconnected.")
            self.utils.reset_color()
            pat_map_key = f"{addr[0]}:{addr[1]}"
            if conn in self.active_connections:
                self.active_connections.remove(conn)
                self.patient_public_keys.pop(pat_map_key)
                self.pat_conn_map.pop(pat_map_key)
                return
                    

        
        self.utils.print_color('Y')
        self.utils.print_info(SIGNATURE_VALID_MESSAGE.decode())
        self.utils.reset_color()

        
                
        # step - 3 : decrypt the session key
        decrypted_session_key = self.elgamal.elgamal_decrypt(c1 , c2 , self.x_doctor , self.p)
        # print(f"decrypted Session Key:  {decrypted_session_key}")
        
        # step - 4 : encrypt the session key
        new_c1, new_c2 = self.elgamal.elgamal_encrypt(decrypted_session_key, self.patient_public_keys[pat_map_key] , self.p, self.g)
        # print(f"Encrypted Session Key: new c1={new_c1}, new c2={new_c2}")
        

        TS_gwn, RN_gwn , id_pat, new_message = self.elgamal.generate_sign_content(new_c1, new_c2, (addr[1]))
        new_r, new_s = self.elgamal.sign_message(self.p,self.g, self.x_doctor, new_message)
        new_message = f"{new_message},{new_r},{new_s}"
        
        # print(" signed msg from doctor: ", new_message)
        conn.send(new_message.encode())
        
        try :
            hashed_session_key_message = conn.recv(1024).decode()
            
            hashed_session_key_message, Ts2_pat = hashed_session_key_message.split(",")
            hashed_session_key_message = int(hashed_session_key_message)
            Ts2_pat = float(Ts2_pat)
            # Ts2_pat = int(Ts2_pat)
            
            if ((float(time.time()) - float(Ts2_pat)) > MAX_DELAY_TIME): #add exit condition here
                self.utils.print_color('R')
                print("Your request to connect with Doctor is discarded as it exceeded max allowed delay")
                self.utils.reset_color()
                
            SKGWN_session_key = self.elgamal.hash_message(f"{decrypted_session_key}{Ts1}{TS_gwn}{RNi}{RN_gwn}{id_pat}{int(self.doctor_port)}")
            hashed_session_key = self.elgamal.hash_message(f"{SKGWN_session_key}{Ts2_pat}")
            # print("Hashed Key: ", hashed_session_key)
            
            if(hashed_session_key_message == hashed_session_key) :
                self.utils.print_color('x')
                self.utils.print_info_same_line(KEY_VERIFICATION.decode())
                self.utils.reset_color()
                self.patient_SKGWN[pat_map_key] = SKGWN_session_key
                self.utils.print_color('x')
                self.utils.print_info_same_line(SESSION_TOKEN_SUCCESS_MESSAGE.decode())
                self.utils.reset_color()
                return True
            
            self.block_list[id_pat] = int(time.time())
            self.utils.print_color('R')
            conn.send("Session Key Missmatch".encode())
            self.utils.print_color('R')
            self.utils.print_info(f"Connection Blocked  due to Session Missmatch from Client {addr[0]}:{addr[1]}")
            self.utils.reset_color()
            if conn in self.active_connections:
                    self.active_connections.remove(conn)
                    self.patient_public_keys.pop(f"{conn.getpeername()[0]}:{conn.getpeername()[1]}")
        except Exception as e :
            self.utils.print_error("Connection Cloed and client disconnected!")
            
            
        conn.close()
        return False
                    
    def construct_group_session_key(self) :
        appended_key = ""
        for key in self.patient_SKGWN:
            appended_key += str(key)
        appended_key += str(self.x_doctor)
        self.gwn_group_session_key = self.elgamal.hash_message(appended_key)
        for conn in self.active_connections:
            enc_grp_session_key = self.aes.encrypt(str(self.gwn_group_session_key), str(self.patient_SKGWN[f"{conn.getpeername()[0]}:{conn.getpeername()[1]}"]))
            
            conn.send(f"New_Group_Key:{enc_grp_session_key}".encode())
            self.utils.print_color('x')
            self.utils.print_info_same_line(GROUP_KEY.decode())
            self.utils.reset_color()
            
            # print(f"c1 are: {enc_grp_session_key}")

    def handle_patient(self, conn, addr):
        """Handles communication with a connected patient."""
        self.active_connections.append(conn)
        self.pat_conn_map[f"{addr[0]}:{addr[1]}"] = conn
        self.mheap.insert(f"{addr[0]}:{addr[1]}", int(time.time()))
        #encrypt p,g,y_doctor
        conn.send(f"{self.p},{self.g},{self.y_doctor}".encode())
        
        y_patient = conn.recv(1024).decode()
        #decrypt y_patient
        # print(f"Received Public Key from Patient {addr[0]}:{addr[1]} => {y_patient}")
        pat_map_key = f"{addr[0]}:{addr[1]}"
        self.patient_public_keys[pat_map_key] = int(y_patient)
        if(self.hand_signature_auth(conn, addr, pat_map_key)) :
            self.construct_group_session_key()
            while True:
                try:
                    message = conn.recv(1024).decode()
                    #decrypt message then read
                    
                    message = self.aes.decrypt(str(message), str(self.patient_SKGWN[pat_map_key])) 
                    self.utils.show_opcode50()
                    if not message or message.lower() == "exit" or message.lower() == "quit":
                        self.utils.print_color('R')
                        print(f"Patient [{addr[0]}:{addr[1]}] disconnected.")
                        self.utils.reset_color()
                        if conn in self.active_connections:
                            self.active_connections.remove(conn)
                            self.patient_public_keys.pop(pat_map_key)
                            self.pat_conn_map.pop(pat_map_key)
                            self.patient_SKGWN.pop(pat_map_key)
                            self.construct_group_session_key()
                        break
                    print(f"\nPatient: {conn.getpeername()[1]}: {message}")

                except Exception as e:
                    self.utils.print_color('R')
                    print(f"Connection disconnected with Patient {addr}.")
                    self.utils.reset_color()
                    if conn in self.active_connections:
                        self.active_connections.remove(conn)
                        self.patient_public_keys.pop(pat_map_key)
                        self.pat_conn_map.pop(pat_map_key)
                        self.patient_SKGWN.pop(pat_map_key)
                        self.construct_group_session_key()
                    break
        
        conn.close()
    
    def session_time_validator(self):
        self.utils.print_color('Y')
        print( "Session Time Validator Thread Started")
        self.utils.reset_color()
        while True :    
            key, value = self.mheap.get_min()
            if  value is not None and value is not None and key in self.pat_conn_map:
                conn = self.pat_conn_map[key]
                # print(f"Checking Session with {key}, {(int(time.time())-value)} ")
                if((int(time.time()) - int(value)) > (self.session_validity_time)) :
                    self.utils.print_color('R')
                    print(f"Session with {key}, {value} is expired, Disconnection Patient")
                    self.utils.reset_color()
                    self.broadcast_message(f"quit", False, conn)
                    self.mheap.remove(key)
            time.sleep(2) # 2 src delay
                    


    def start_connection(self):
        """
        Start the tracker server and handle connections
        """
        # Create socket
        try:
            tracker_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tracker_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            
            # Bind socket
            tracker_socket.bind((self.doctor_ip, self.doctor_port))
            tracker_socket.listen(3)
            
            self.print_connection_initiation_message()
            
            # Start quit functionality handler thread
            quit_thread = threading.Thread(target=self.handle_doctor_input, daemon=True)
            quit_thread2 = threading.Thread(target=self.session_time_validator, daemon=True)
            quit_thread.start()
            quit_thread2.start()
            
            # Thread list to manage client connections
            thread_vector = []
            
            
            # port = 6000
            # self.block_list[port] = int(time.time())

            while True:
                client_socket, client_address = tracker_socket.accept()
                port = (client_address[1])
                flag_to_start = True
                if port in self.block_list:
                   delaTime = int(time.time()) - self.block_list[port]
                   if( (delaTime) >  self.BlOCKED_TIME) :
                        self.utils.print_color('Y')
                        print(f"Unblocked client after {delaTime} seconds {client_address[1]}")
                        self.utils.reset_color()
                        del self.block_list[client_address[1]]
                   else :
                       client_socket.send("Blocked".encode())
                       flag_to_start = False
                       self.utils.print_color('R')
                       self.utils.print_info(f"Connection is Blocked to this Client {client_address[0]}:{client_address[1]}")
                       self.utils.reset_color()
                       client_socket.close()
                
                if(flag_to_start) :
                    
                    client_socket.send("Ok".encode())
                    self.utils.print_color('g')
                    self.utils.print_info(f"Connection Accepted from Patient {client_address[0]}:{client_address[1]}")
                    self.utils.reset_color()
                    
                    # Create and start a new thread for each client
                    client_thread = threading.Thread(
                        target=self.handle_patient, 
                        args=(client_socket,client_address),
                        daemon=True
                    )
                    thread_vector.append(client_thread)
                    client_thread.start()
        
        except Exception as e:
            self.utils.print_error(f"Server error: {e}")
        
        finally:
            # Close socket and join threads
            if 'tracker_socket' in locals():
                tracker_socket.close()

    def print_connection_initiation_message(self):
        self.utils.print_color('c')
        self.utils.print_info(f"Server is running on {self.doctor_ip}:{self.doctor_port}")
        self.utils.reset_color()
        
        self.utils.print_color('b')
        self.utils.print_info("Listening....")
        self.utils.reset_color()

    def handle_doctor_quit(self):
        try:
            # Close all connections if doctor exits
            for conn in self.active_connections:
                conn.close()
            self.active_connections.clear()

            
            self.utils.print_color('x')
            self.utils.print_info_same_line(DISCONNECT_SUCCESS_MESSAGE.decode())
            self.utils.reset_color()
            
            self.utils.print_color('R')
            print("Closing doctor device...")
            self.utils.reset_color()
            print("Closed!")
            os._exit(0)

        except Exception as e:
            self.utils.print_error(f"Error closing tracker: {e}")
    

def main():
    if len(sys.argv) != 2:
        print("Usage: python doctor.py <doctor_info.txt>")
        sys.exit(1)
    
    doctor_server = DoctorServer(sys.argv[1])
    doctor_server.start_connection()

if __name__ == "__main__":
    main()
