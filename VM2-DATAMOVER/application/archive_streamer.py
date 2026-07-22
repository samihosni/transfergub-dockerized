#!/usr/bin/env python3

"""

archive_streamer.py — port 9001

Deploy identically on BOTH se01fz99fxd003 AND se01fz99fxd004.



Handles:

  POST /archive      — streams tar.gz of a folder (zero-copy, no zip)

  GET/PROPFIND /dav/ — real WebDAV server (PROPFIND/PUT/DELETE/LOCK/MKCOL/

                       COPY/MOVE with proper XML 207 Multi-Status responses)

                       Mountable as a Windows network drive.

  GET  /browse       — legacy HTML directory browse (kept for any direct

                       /browse callers; /dav/ is the real WebDAV path)

"""



import os

import tarfile

import logging

import html

from datetime import datetime, timezone

from http.server import HTTPServer, BaseHTTPRequestHandler

from urllib.parse import quote, unquote



logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

log = logging.getLogger("archive_streamer")





def http_date(ts):

    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime('%a, %d %b %Y %H:%M:%S GMT')





def iso_date(ts):

    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')





def escape_xml(s):

    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')





class WebDAVHandler(BaseHTTPRequestHandler):



    def log_message(self, format, *args):

        log.info("%s %s", self.address_string(), format % args)



    # ── Routing ────────────────────────────────────────────────────────────



    def do_OPTIONS(self):

        self.send_response(200)

        self._dav_headers()

        self.send_header('Content-Length', '0')

        self.end_headers()



    def do_HEAD(self):

        self._handle_get(head_only=True)



    def do_GET(self):

        if self.path.startswith('/browse') or self.path.startswith('/dav'):

            self._handle_get()

        elif self.path == '/archive' or self.path.startswith('/archive'):

            self.send_error(405, "Use POST for /archive")

        else:

            self.send_error(404)



    def do_POST(self):

        if self.path == '/archive':

            self._handle_archive()

        else:

            self.send_error(404)



    def do_PROPFIND(self):

        self._handle_propfind()



    def do_PROPPATCH(self):

        self.send_response(207)

        self._dav_headers()

        body = b'<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"></D:multistatus>'

        self.send_header('Content-Length', str(len(body)))

        self.end_headers()

        self.wfile.write(body)



    def do_MKCOL(self):

        fs_path = self._get_fs_path()

        if fs_path is None:

            return

        if os.path.exists(fs_path):

            self.send_response(405)

            self.end_headers()

            return

        try:

            os.makedirs(fs_path)

            self.send_response(201)

            self.end_headers()

        except Exception as e:

            self.send_error(500, str(e))



    def do_DELETE(self):

        fs_path = self._get_fs_path()

        if fs_path is None:

            return

        try:

            import shutil

            if os.path.isdir(fs_path):

                shutil.rmtree(fs_path)

            else:

                os.remove(fs_path)

            self.send_response(204)

            self.end_headers()

        except Exception as e:

            self.send_error(500, str(e))



    def do_PUT(self):

        fs_path = self._get_fs_path()

        if fs_path is None:

            return

        length = int(self.headers.get('Content-Length', 0))

        os.makedirs(os.path.dirname(fs_path), exist_ok=True)

        try:

            with open(fs_path, 'wb') as f:

                remaining = length

                while remaining > 0:

                    chunk = self.rfile.read(min(65536, remaining))

                    if not chunk:

                        break

                    f.write(chunk)

                    remaining -= len(chunk)

            self.send_response(201)

            self.end_headers()

        except Exception as e:

            self.send_error(500, str(e))



    def do_LOCK(self):

        """Minimal LOCK — return a fake lock token so Windows is happy."""

        self.send_response(200)

        self._dav_headers()

        token = 'urn:uuid:fex-lock-00000000-0000-0000-0000-000000000001'

        body = f'''<?xml version="1.0" encoding="utf-8"?>

<D:prop xmlns:D="DAV:">

  <D:lockdiscovery>

    <D:activelock>

      <D:locktype><D:write/></D:locktype>

      <D:lockscope><D:exclusive/></D:lockscope>

      <D:depth>0</D:depth>

      <D:timeout>Second-3600</D:timeout>

      <D:locktoken><D:href>{token}</D:href></D:locktoken>

      <D:lockroot><D:href>{self.path}</D:href></D:lockroot>

    </D:activelock>

  </D:lockdiscovery>

</D:prop>'''.encode('utf-8')

        self.send_header('Lock-Token', f'<{token}>')

        self.send_header('Content-Length', str(len(body)))

        self.end_headers()

        self.wfile.write(body)



    def do_UNLOCK(self):

        self.send_response(204)

        self._dav_headers()

        self.end_headers()



    def do_COPY(self):

        self._handle_copy_move(move=False)



    def do_MOVE(self):

        self._handle_copy_move(move=True)



    # ── Helpers ────────────────────────────────────────────────────────────



    def _dav_headers(self):

        self.send_header('DAV', '1, 2')

        self.send_header('MS-Author-Via', 'DAV')

        self.send_header('Allow', 'OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK')

        self.send_header('Access-Control-Allow-Origin', '*')

        self.send_header('Access-Control-Allow-Methods', 'OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK')

        self.send_header('Access-Control-Allow-Headers', 'Depth, Content-Type, Authorization, X-Browse-Path, X-Original-URI')



    def _get_base_and_sub(self):

        """Returns (base_path, fs_path, share_root_url) from headers + request path.

        base_path comes from X-Browse-Path (set by nginx auth_request -> verify-link).

        Sub-path is parsed out of X-Original-URI: /dav/<token>[/sub/path]."""

        base_path    = self.headers.get('X-Browse-Path', '').strip()

        original_uri = self.headers.get('X-Original-URI', self.path).strip()



        uri_parts      = original_uri.split('/')

        share_root_url = '/' + uri_parts[1] + '/' + uri_parts[2] if len(uri_parts) >= 3 else original_uri

        sub_path       = unquote('/'.join(uri_parts[3:])).strip('/')



        if sub_path:

            fs_path = os.path.normpath(os.path.join(base_path, sub_path))

            if not fs_path.startswith(os.path.normpath(base_path)):

                return None, None, None

        else:

            fs_path = os.path.normpath(base_path)



        return base_path, fs_path, share_root_url



    def _get_fs_path(self):

        base_path, fs_path, _ = self._get_base_and_sub()

        if base_path is None:

            self.send_error(403, "Access denied")

            return None

        if not fs_path:

            self.send_error(400, "Missing X-Browse-Path")

            return None

        return fs_path



    def _handle_get(self, head_only=False):

        base_path, fs_path, share_root_url = self._get_base_and_sub()



        if base_path is None:

            self.send_error(403)

            return

        if not base_path:

            self.send_error(400, "Missing X-Browse-Path")

            return

        if not os.path.exists(fs_path):

            self.send_error(404)

            return



        if os.path.isfile(fs_path):

            self._serve_file(fs_path, head_only)

        else:

            self._serve_directory_html(fs_path, share_root_url, head_only)



    def _serve_file(self, fs_path, head_only=False):

        size     = os.path.getsize(fs_path)

        mtime    = os.path.getmtime(fs_path)

        filename = os.path.basename(fs_path)

        ext      = os.path.splitext(filename)[1].lower()

        mime_map = {

            '.txt': 'text/plain', '.html': 'text/html', '.pdf': 'application/pdf',

            '.png': 'image/png',  '.jpg': 'image/jpeg', '.gif': 'image/gif',

            '.json': 'application/json', '.xml': 'application/xml',

            '.zip': 'application/zip', '.tar': 'application/x-tar',

            '.gz': 'application/gzip', '.csv': 'text/csv',

        }

        mime = mime_map.get(ext, 'application/octet-stream')



        self.send_response(200)

        self._dav_headers()

        self.send_header('Content-Type', mime)

        self.send_header('Content-Length', str(size))

        self.send_header('Last-Modified', http_date(mtime))

        self.send_header('ETag', f'"{int(mtime)}-{size}"')

        self.send_header('Content-Disposition', f'attachment; filename="{filename}"')

        self.end_headers()



        if not head_only:

            with open(fs_path, 'rb') as f:

                while True:

                    chunk = f.read(1024 * 1024)

                    if not chunk:

                        break

                    self.wfile.write(chunk)



    def _serve_directory_html(self, fs_path, share_root_url, head_only=False):

        """HTML directory listing for plain browser GET access (not WebDAV)."""

        original_uri = self.headers.get('X-Original-URI', self.path).strip()

        uri_parts    = original_uri.split('/')

        sub_path     = unquote('/'.join(uri_parts[3:])).strip('/')

        link_prefix  = share_root_url + ('/' + quote(sub_path) if sub_path else '')



        try:

            entries = sorted(os.scandir(fs_path), key=lambda e: (not e.is_dir(), e.name))

        except PermissionError:

            self.send_error(403)

            return



        rows = []

        if sub_path:

            parent_sub = sub_path.rsplit('/', 1)[0] if '/' in sub_path else ''

            parent_url = share_root_url + ('/' + quote(parent_sub) if parent_sub else '') + '/'

            rows.append(f'<tr><td>📁 <a href="{parent_url}">.. (parent)</a></td><td>Folder</td><td></td><td></td></tr>')



        for entry in entries:

            icon    = '📁' if entry.is_dir() else '📄'

            size    = '' if entry.is_dir() else f'{entry.stat().st_size:,} bytes'

            mtime   = datetime.fromtimestamp(entry.stat().st_mtime).strftime('%Y-%m-%d %H:%M')

            suffix  = '/' if entry.is_dir() else ''

            link    = f"{link_prefix}/{quote(entry.name)}{suffix}"

            rows.append(f'<tr><td>{icon} <a href="{link}">{html.escape(entry.name)}</a></td>'

                       f'<td>{"Folder" if entry.is_dir() else "File"}</td>'

                       f'<td>{size}</td><td style="color:#8b90a4">{mtime}</td></tr>')



        folder_name = os.path.basename(fs_path)

        body = f'''<!DOCTYPE html><html><head><meta charset="UTF-8">

<title>Index of {html.escape(folder_name)}</title>

<style>

body{{font-family:monospace;background:#0f1117;color:#e8eaf0;padding:2rem}}

h2{{color:#4f8ef7;margin-bottom:1.5rem}}

table{{border-collapse:collapse;width:100%}}

th{{text-align:left;color:#8b90a4;padding:8px 16px;border-bottom:1px solid #2e3347;font-size:12px;text-transform:uppercase;letter-spacing:.8px}}

td{{padding:10px 16px;border-bottom:1px solid #1a1d27;font-size:14px}}

tr:hover td{{background:#1a1d27}}

a{{color:#4f8ef7;text-decoration:none}}

a:hover{{text-decoration:underline}}

</style></head><body>

<h2>📁 {html.escape(folder_name)}</h2>

<table><thead><tr><th>Name</th><th>Type</th><th>Size</th><th>Modified</th></tr></thead>

<tbody>{"".join(rows)}</tbody></table>

</body></html>'''



        body_bytes = body.encode('utf-8')

        self.send_response(200)

        self._dav_headers()

        self.send_header('Content-Type', 'text/html; charset=utf-8')

        self.send_header('Content-Length', str(len(body_bytes)))

        self.end_headers()

        if not head_only:

            self.wfile.write(body_bytes)



    def _handle_propfind(self):

        """Real PROPFIND returning XML 207 Multi-Status — required for

        Windows 'Map Network Drive' to recognize this as real WebDAV."""

        base_path, fs_path, share_root_url = self._get_base_and_sub()



        if base_path is None:

            self.send_response(403)

            self.end_headers()

            return

        if not base_path:

            self.send_response(400)

            self.end_headers()

            return

        if not os.path.exists(fs_path):

            self.send_response(404)

            self.end_headers()

            return



        depth = self.headers.get('Depth', '1')

        original_uri = self.headers.get('X-Original-URI', self.path).strip()

        uri_parts    = original_uri.split('/')

        sub_path     = unquote('/'.join(uri_parts[3:])).strip('/')

        link_prefix  = share_root_url + ('/' + quote(sub_path) if sub_path else '')



        responses = []



        def make_response(entry_path, href):

            s       = os.stat(entry_path)

            is_dir  = os.path.isdir(entry_path)

            mtime   = iso_date(s.st_mtime)

            ctime   = iso_date(s.st_ctime)

            size    = s.st_size if not is_dir else 0

            restype = '<D:resourcetype><D:collection/></D:resourcetype>' if is_dir else '<D:resourcetype/>'

            ctype   = 'httpd/unix-directory' if is_dir else 'application/octet-stream'

            etag    = f'"{int(s.st_mtime)}-{s.st_size}"'



            return f'''<D:response>

  <D:href>{escape_xml(href)}</D:href>

  <D:propstat>

    <D:prop>

      <D:displayname>{escape_xml(os.path.basename(entry_path))}</D:displayname>

      {restype}

      <D:getcontentlength>{size}</D:getcontentlength>

      <D:getcontenttype>{ctype}</D:getcontenttype>

      <D:getlastmodified>{mtime}</D:getlastmodified>

      <D:creationdate>{ctime}</D:creationdate>

      <D:getetag>{etag}</D:getetag>

      <D:supportedlock>

        <D:lockentry>

          <D:lockscope><D:exclusive/></D:lockscope>

          <D:locktype><D:write/></D:locktype>

        </D:lockentry>

      </D:supportedlock>

    </D:prop>

    <D:status>HTTP/1.1 200 OK</D:status>

  </D:propstat>

</D:response>'''



        href_self = link_prefix + ('/' if os.path.isdir(fs_path) else '')

        responses.append(make_response(fs_path, href_self))



        if depth != '0' and os.path.isdir(fs_path):

            try:

                for entry in sorted(os.scandir(fs_path), key=lambda e: (not e.is_dir(), e.name)):

                    suffix     = '/' if entry.is_dir() else ''

                    child_href = f"{link_prefix}/{quote(entry.name)}{suffix}"

                    responses.append(make_response(entry.path, child_href))

            except PermissionError:

                pass



        body = ('<?xml version="1.0" encoding="utf-8"?>\n'

                '<D:multistatus xmlns:D="DAV:">\n'

                + '\n'.join(responses) +

                '\n</D:multistatus>').encode('utf-8')



        self.send_response(207)

        self._dav_headers()

        self.send_header('Content-Type', 'application/xml; charset=utf-8')

        self.send_header('Content-Length', str(len(body)))

        self.end_headers()

        self.wfile.write(body)



    def _handle_copy_move(self, move=False):

        base_path, fs_src, share_root_url = self._get_base_and_sub()

        if base_path is None:

            self.send_error(403)

            return



        dest_header = self.headers.get('Destination', '')

        if not dest_header:

            self.send_error(400, "Missing Destination header")

            return



        from urllib.parse import urlparse

        dest_parsed = urlparse(dest_header)

        dest_uri    = dest_parsed.path



        uri_parts   = dest_uri.split('/')

        dest_sub    = unquote('/'.join(uri_parts[3:])).strip('/')

        fs_dest     = os.path.normpath(os.path.join(base_path, dest_sub)) if dest_sub else base_path



        if not fs_dest.startswith(os.path.normpath(base_path)):

            self.send_error(403, "Destination outside share")

            return



        try:

            import shutil

            if move:

                shutil.move(fs_src, fs_dest)

            else:

                if os.path.isdir(fs_src):

                    shutil.copytree(fs_src, fs_dest)

                else:

                    shutil.copy2(fs_src, fs_dest)

            self.send_response(201)

            self.end_headers()

        except Exception as e:

            self.send_error(500, str(e))



    def _handle_archive(self):

        """Streams a TAR of a folder. Uncompressed by default ('tar' mode,

        true zero-copy — no CPU-bound compression step, much faster for

        large folders/files). Pass X-Archive-Format: targz explicitly if

        compression is actually wanted (slower, CPU-bound, smaller output)."""

        folder_path = self.headers.get('X-Archive-Path', '').strip()

        fmt         = self.headers.get('X-Archive-Format', 'tar').strip().lower()



        if not folder_path or not os.path.isdir(folder_path):

            self.send_error(404, "Directory not found")

            return



        folder_name = os.path.basename(folder_path.rstrip('/'))

        log.info("Streaming %s of %s", fmt, folder_path)

        self._stream_tar(folder_path, folder_name, compress=(fmt == 'targz'))



    def _stream_tar(self, folder_path, folder_name, compress=False):

        ext      = ".tar.gz" if compress else ".tar"

        mode     = "w|gz" if compress else "w|"

        filename = f"{folder_name}{ext}"

        self.send_response(200)

        self.send_header('Content-Type', 'application/x-tar')

        self.send_header('Content-Disposition', f'attachment; filename="{filename}"')

        self.send_header('Transfer-Encoding', 'chunked')

        self.send_header('Access-Control-Allow-Origin', '*')

        self.end_headers()



        # Larger buffer (32MB vs original 10MB) -> fewer chunk-framing

        # round-trips for big files, meaningfully faster on multi-GB transfers.

        BUFFER_THRESHOLD = 32 * 1024 * 1024



        class ChunkedWriter:

            def __init__(self, wfile):

                self.wfile = wfile

                self.buf   = b''

            def write(self, data):

                self.buf += data

                if len(self.buf) > BUFFER_THRESHOLD:

                    self.flush()

                return len(data)

            def flush(self):

                if self.buf:

                    self.wfile.write(f"{len(self.buf):x}\r\n".encode())

                    self.wfile.write(self.buf)

                    self.wfile.write(b"\r\n")

                    self.wfile.flush()

                    self.buf = b''

            def close(self):

                self.flush()

                self.wfile.write(b"0\r\n\r\n")

                self.wfile.flush()



        writer = ChunkedWriter(self.wfile)

        try:

            # bufsize on tf.add's internal copy loop - default is 10240 (10KB!)

            # which is tiny for multi-GB files. Use a much larger copy buffer.

            with tarfile.open(fileobj=writer, mode=mode, bufsize=4 * 1024 * 1024) as tf:

                tf.add(folder_path, arcname=folder_name)

        finally:

            writer.close()





if __name__ == '__main__':

    server = HTTPServer((os.getenv('ARCHIVE_BIND_HOST', '127.0.0.1'), 9001), WebDAVHandler)

    log.info("WebDAV/Archive streamer listening on 127.0.0.1:9001")

    server.serve_forever()
