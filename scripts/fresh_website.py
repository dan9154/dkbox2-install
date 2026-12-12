"""Split the default web root by hostname without changing transport locations."""
from node_config import validate_node

PORT=19180
MARKER='# DKBOX ordinary website routing'


def configure(original,node):
    validate_node(node)
    if not node.get('cover_website'):raise ValueError('Website content required')
    if MARKER in original:raise ValueError('Website already configured; no replay')
    needle='proxy_pass http://127.0.0.1:9118;'
    # The first cover backend is the TLS site. A later gRPC fallback stays intact.
    if needle not in original:raise ValueError('Expected Lampac cover location missing')
    updated=original.replace(needle,'proxy_pass $dkbox_ordinary_origin;',1)
    prefix=MARKER+'\nmap $host $dkbox_ordinary_origin {\n    default http://127.0.0.1:9118;\n    '+node['address']+' http://127.0.0.1:'+str(PORT)+';\n}\n'
    suffix='\nserver {\n    listen 127.0.0.1:'+str(PORT)+';\n    server_name _;\n    root /var/www/dkbox2-cover;\n    index index.html;\n    location / { try_files $uri $uri/ =404; }\n}\n'
    return prefix+updated+suffix
