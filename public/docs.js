// Renders /api/openapi.json as a simple table (no third-party scripts).
const spec = await fetch('/api/openapi.json').then((r) => r.json());
document.querySelector('#desc').textContent = spec.info.description;
const rows = document.querySelector('#rows');
for (const [path, ops] of Object.entries(spec.paths)) {
  for (const [method, op] of Object.entries(ops)) {
    const tr = document.createElement('tr');
    const cells = [
      method.toUpperCase(),
      path,
      op.summary ?? '',
      op.security ? 'Bearer' : '—',
      Object.entries(op.responses ?? {}).map(([code, r]) => `${code} ${r.description}`).join('\n'),
    ];
    cells.forEach((text, i) => {
      const td = document.createElement('td');
      if (i === 0) td.className = 'method';
      if (i === 1) {
        const c = document.createElement('code');
        c.textContent = text;
        td.append(c);
      } else {
        td.textContent = text;
        td.style.whiteSpace = i === 4 ? 'pre-line' : '';
      }
      tr.append(td);
    });
    rows.append(tr);
  }
}
