import os, sys
from ports import pick_free_port, is_port_bindable

def get_free_port(preferred=None):
    """Use the requested port if it is bindable, otherwise take one from the pool."""
    if preferred:
        preferred = int(preferred)
        if is_port_bindable(preferred):
            return preferred
    return pick_free_port()

if __name__ == "__main__":
    port = get_free_port(os.environ.get("DARKWEB_PORT"))
    recon_port = os.environ.get("RECON_PORT_FIXED")
    if not str(recon_port).isdigit() or int(recon_port) == port:
        recon_port = pick_free_port(exclude=(port,))
    os.environ["RECON_PORT"] = str(port)
    os.environ["DARKWEB_PORT_FIXED"] = str(port)
    os.environ["RECON_PORT_FIXED"] = str(recon_port)
    
    print("=" * 60)
    print(f"[*] DarkWeb Server running on: http://127.0.0.1:{port}/darkweb")
    print(f"[*] Linked with Recon Server on: http://127.0.0.1:{recon_port}/")
    print("=" * 60)
    
    # Import and run the Flask application directly on this port
    sys.path.insert(0, os.path.dirname(__file__))
    from app import app
    app.run(host="127.0.0.1", port=port, debug=False)
