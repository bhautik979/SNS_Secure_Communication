import os
import socket
import sys
import time
import random
import threading

from display import Display, SIGNATURE_INVALID_MESSAGE , SIGNATURE_VALID_MESSAGE, MAX_DELAY_TIME, GROUP_KEY_INIT
from elGamal import ElGamalAlgo, AESEnc

class Patient:
    def __init__(self, patient_ip, patient_port, doctor_info_file):
        self.patient_ip = patient_ip
        self.patient_port = int(patient_port)
        self.doctor_ip, self.doctor_port = self.read_doctor_info(doctor_info_file)
        self.elgamal = ElGamalAlgo()
        self.aes = AESEnc()
        self.utils = Display()
        self.running = True
        self.doctor_public_key = None
        self.p, self.g, self.x_patient, self.y_patient = None, None, None, None
        self.SKGWN_session_key = None
        self.SKGWN_group_key = GROUP_KEY_INIT

    def read_doctor_info(self, filename):
        """Reads doctor's IP and Port from a file."""
        with open(filename, "r") as file:
            doctor_ip = file.readline().strip()
            doctor_port = int(file.readline().strip())
        return doctor_ip, doctor_port

    def connect_to_doctor(self, client):
        """Establishes a connection with the doctor's server."""
        max_retries = 3
        for attempt in range(max_retries+1):
            try:
                client.connect((self.doctor_ip, self.doctor_port))
                break
            except socket.error:
                if attempt == max_retries:
                    self.utils.print_color('c')
                    self.utils.print_error("Failed to connect after retrying")
                    self.utils.reset_color()
                    sys.exit(1)
                print(f"Connection attempt {attempt + 1} failed. Retrying...")
                time.sleep(2)

    def receive_doctor_public_key(self, client):
        """Receives the doctor's public key."""
        data = client.recv(1024).decode()
        self.p, self.g, self.doctor_public_key = map(int, data.split(','))
        self.x_patient, self.y_patient = self.elgamal.generate_keys(self.p, self.g)
        client.send(str(self.y_patient).encode())

        # Receive the initial greeting
        greeting = client.recv(1024).decode()

    def perform_authentication(self, client):
        """Performs authentication using ElGamal encryption."""
        KDi_GWN = random.randint(2, 137)  # Random Session key for patient and doctor
        
        c1, c2 = self.elgamal.elgamal_encrypt(KDi_GWN, self.doctor_public_key, self.p, self.g)
        TS1, RN1 , ID_doc, message = self.elgamal.generate_sign_content(c1, c2, int(self.doctor_port))
        r, s = self.elgamal.sign_message(self.p,self.g, self.x_patient, message)
        message = f"{message},{r},{s}"
        client.send(message.encode())
        
        
        message = client.recv(1024).decode()
        
        if(message == "Discarded!") :
            self.utils.print_error("Retry connecting, doctor discarded due to invalid signature!")
            os._exit(0)
            
        message, r, s = message.split(",")
        r, s = map(int, [r, s])  
        TS_gwn, Rn_gmn, message, c1, c2, isIdValid = self.elgamal.split_signature_content(message, int(self.patient_port) )
        if(not isIdValid) :
            print("Id invalid discard the msg")
        if (((float(time.time())) - float(TS_gwn)) > MAX_DELAY_TIME): #add exit condition here
            self.running = False
            print(f"Your request to connect with Doctor is discarded as it exceeded max allowed delay by {round(((float(time.time())) - float(TS_gwn))*1000,3)} ms")
        else :            
            # step - 2 : verify the signature
            valid = self.elgamal.verify_signature(self.p, self.g, self.doctor_public_key, message, r, s)
            
            if(not valid) :
                self.utils.print_color('R')
                self.utils.print_error(SIGNATURE_INVALID_MESSAGE.decode()) #TODO add the exit condition here
                self.utils.reset_color()
            else :
                self.utils.print_color('Y')
                self.utils.print_info(SIGNATURE_VALID_MESSAGE.decode())
                self.utils.reset_color()
        
        
        Ts2 = float(time.time())
        self.SKGWN_session_key = self.elgamal.hash_message(f"{KDi_GWN}{TS1}{TS_gwn}{RN1}{Rn_gmn}{self.patient_port}{ID_doc}")
        hashed_session_key = self.elgamal.hash_message(f"{self.SKGWN_session_key}{Ts2}")
        hashed_session_key_message = f"{hashed_session_key},{Ts2}"
        client.send(hashed_session_key_message.encode())
        
        
    
    def receive_messages(self, client):
        """Thread function to continuously receive messages from the doctor."""
        while self.running:
            try:
                doctor_response = client.recv(1024).decode()
                if not doctor_response:
                    print("Connection closed!")
                    self.running = False
                    os._exit(0)
                
                if doctor_response.startswith("New_Group_Key:"):
                    # Handle the new key message
                    new_enc_grp_key = doctor_response[len("New_Group_Key:"):].strip()
                    self.SKGWN_group_key  = self.aes.decrypt(str(new_enc_grp_key), str(self.SKGWN_session_key))
                    # self.utils.show_opcode50()
                    # print(f"Group Session Key received: {self.SKGWN_group_key}")
                    continue

                if doctor_response.startswith("Broadcast:"):
                    # Handle the broadcast message
                    doctor_response = doctor_response[len("Broadcast:"):].strip()
                    doctor_response = self.aes.decrypt(str(doctor_response), str(self.SKGWN_group_key)) 
                    self.utils.show_opcode50()
                    if not ((doctor_response == "exit") or (doctor_response == "quit")) :
                        print(f"Broadcast received: {doctor_response}")
                else :
                    print(f"\nDoctor: {doctor_response}")

                if doctor_response.strip().lower() == "exit" or doctor_response.strip().lower() == "quit":
                    print("Doctor has ended the session.")
                    self.running = False
                    os._exit(0)
            except Exception as e:
                if self.running:
                    print("Connection lost.")
                self.running = False
                break
    
    def send_messages(self, client):
        """Thread function to handle sending messages to the doctor."""
        while self.running:
            try:
                message = input().strip()
                message = self.aes.encrypt(str(message), str(self.SKGWN_session_key)) 
                self.utils.show_opcode40()
                client.send(message.encode())
                
                if message.lower() == "exit" or message.lower() == "quit":
                    os._exit(0)
            except:
                print("Error sending message.")
                self.running = False
                break
    def check_block(self, client) :
        doctor_response = client.recv(1024).decode()
        if doctor_response.startswith("Blocked"):
            print("Doctor has blocked you.")
            return True
        return False

    def print_user_Id(self) :
        self.utils.print_info(f"Allocated User ID: {self.patient_port}")
        
    def start_communication(self):
        """Handles message exchange between patient and doctor."""
        
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.bind((self.patient_ip, self.patient_port))
        self.connect_to_doctor(client)
        if self.check_block(client) :
            client.close()
            os._exit(0)
        
        self.print_user_Id()
        self.receive_doctor_public_key(client)
        self.perform_authentication(client)

        receive_thread = threading.Thread(target=self.receive_messages, args=(client,))
        receive_thread.daemon = True
        receive_thread.start()
        
        # Handle sending messages in the main thread
        self.send_messages(client)
        client.close()

def main():
    """Main function to initialize and run the Patient program."""
    if len(sys.argv) != 3:
        print("Usage: python patient.py <patient_ip:patient_port> <doctor_info.txt>")
        sys.exit(1)

    # Extract Patient IP and Port
    patient_ip, patient_port = sys.argv[1].split(':')

    patient = Patient(patient_ip, patient_port, sys.argv[2])
    patient.start_communication()


if __name__ == "__main__":
    main()
    
    