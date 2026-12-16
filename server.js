const http = require('http');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, 'public');

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (url.pathname === '/api/lookup') {
    const ip = url.searchParams.get('ip') || '';

    const valid =
      /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip) ||
      /^[0-9a-fA-F:]+$/.test(ip);

    if (!valid) {
      res.writeHead(400);
      return res.end(JSON.stringify({message:'IP tidak valid'}));
    }

    try {
      const endpoint =
        'http://ip-api.com/json/' +
        encodeURIComponent(ip) +
        '?fields=status,message,country,countryCode,regionName,city,as,query';

      const response = await fetch(endpoint);
      const data = await response.json();

      if (!response.ok || data.status !== 'success') {
        throw new Error(data.message || 'IP tidak ditemukan');
      }

      const asnMatch = String(data.as || '').match(/^AS(\d+)/i);

      const result = {
        ip: data.query,
        country: data.country,
        country_code: data.countryCode,
        state: data.regionName,
        city: data.city,
        asn: asnMatch ? asnMatch[1] : ''
      };

      res.writeHead(200, {
        'Content-Type':'application/json'
      });

      return res.end(JSON.stringify(result));

    } catch(error) {
      res.writeHead(500, {
        'Content-Type':'application/json'
      });

      return res.end(JSON.stringify({
        message:error.message
      }));
    }
  }

  const file = url.pathname === '/'
    ? 'index.html'
    : url.pathname.slice(1);

  const full = path.resolve(root, file);

  if (!full.startsWith(root + path.sep)) {
    res.writeHead(403);
    return res.end('Forbidden');
  }

  fs.readFile(full, (err, content) => {
    if (err) {
      res.writeHead(404);
      return res.end('File tidak ditemukan');
    }

    res.writeHead(200, {
      'Content-Type':'text/html; charset=utf-8'
    });

    res.end(content);
  });
});

server.listen(process.env.PORT || 8080, '0.0.0.0', () => {
  console.log('SHERAA PROXY: http://127.0.0.1:8080');
});
