import sys

HANDSHAKE_REQUEST_MESSAGE = "handshake"
HANDSHAKE_SUCCESS_MESSAGE = "success handshake\n".encode('utf-8')
HANDSHAKE_FAILED_MESSAGE = "failed handshake\n".encode('utf-8')
HMAC_MISMATCH_MESSAGE = "HMAC Mismatched"
SESSION_MISMATCH_MESSAGE = "Session Token Authentication Failed!"
SIGNATURE_VALID_MESSAGE = "Signature is Valid".encode('utf-8')
SIGNATURE_INVALID_MESSAGE = "Signature is Invalid".encode('utf-8')

KEY_VERIFICATION = "OPCODE: 10\n".encode('utf-8')
SESSION_TOKEN_SUCCESS_MESSAGE =  "OPCODE: 20\n".encode('utf-8')
GROUP_KEY =  "OPCODE: 30\n".encode('utf-8')
ENC_MSG =  "OPCODE: 40\n".encode('utf-8')
DEC_MSG =  "OPCODE: 50\n".encode('utf-8')
DISCONNECT_SUCCESS_MESSAGE = "OPCODE: 60\n".encode('utf-8')

MAX_DELAY_TIME = float(10)
PERF_VIEW = False
GROUP_KEY_INIT = 1
BLOCKED_TIME_THRESHOLD = 50
SESSION_VALIDITY = 500



class Display:
    def print_color(self, color_code):
        """Print text in specified color"""
        colors = {
            'R': '\033[91m',  # Red
            'g': '\033[92m',  # Green
            'c': '\033[96m',  # Cyan
            'b': '\033[94m',  # Blue
            'B': '\033[95m',  # Magenta
            'Y': '\033[93m',  # Yellow
            'x': '\033[90m',  # Gray
            'w': '\033[37m',  # white
        }
        print(colors.get(color_code, ''), end='')
    
    def reset_color(self):
        print('\033[0m', end='')
        sys.stdout.flush()

    
    def print_info(self, message):
        """Print informational message"""
        print(message)

    
    def print_info_same_line(self,message, end=''):
        print(message, end=end)
    
    def print_error(self, message):
        """Print error message"""
        print(f"ERROR: {message}")
        
    def show_opcode40(self) :
        self.print_color('x')
        self.print_info_same_line(ENC_MSG.decode())
        self.reset_color()
    
    def show_opcode50(self) :
        self.print_color('x')
        self.print_info_same_line(DEC_MSG.decode())
        self.reset_color()