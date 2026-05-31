// charts.js — Pure SVG chart rendering, no external dependencies.

/**
 * Render a horizontal bar chart into the given container element.
 * @param {HTMLElement} container
 * @param {Array<{label: string, value: number, color?: string}>} data
 */
function renderBarChart(container, data) {
  container.innerHTML = '';
  if (!data || data.length === 0) {
    container.innerHTML = '<span style="color:#6B7280;font-size:12px">' + noDataLabel() + '</span>';
    return;
  }

  var maxVal = Math.max(...data.map(function(d) { return d.value; }));
  if (maxVal === 0) maxVal = 1;

  var barH = 28;
  var gap = 6;
  var labelW = 140;
  var valueW = 50;
  var chartW = container.clientWidth || 400;
  var barAreaW = chartW - labelW - valueW - 16;
  if (barAreaW < 80) barAreaW = 80;
  var svgH = data.length * (barH + gap) + gap;

  var defaultColors = ['#4F46E5', '#6366f1', '#818cf8', '#a5b4fc', '#c7d2fe', '#059669', '#B45309'];

  var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('width', '100%');
  svg.setAttribute('viewBox', '0 0 ' + chartW + ' ' + svgH);
  svg.style.display = 'block';

  for (var i = 0; i < data.length; i++) {
    var d = data[i];
    var y = gap + i * (barH + gap);
    var w = (d.value / maxVal) * barAreaW;
    var color = d.color || defaultColors[i % defaultColors.length];

    // Label
    var text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    text.setAttribute('x', labelW - 8);
    text.setAttribute('y', y + barH / 2 + 4);
    text.setAttribute('text-anchor', 'end');
    text.setAttribute('fill', '#6B7280');
    text.setAttribute('font-size', '11');
    text.setAttribute('font-family', "'JetBrains Mono', monospace");
    text.textContent = truncate(d.label, 18);
    svg.appendChild(text);

    // Bar background
    var bgRect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bgRect.setAttribute('x', labelW);
    bgRect.setAttribute('y', y);
    bgRect.setAttribute('width', barAreaW);
    bgRect.setAttribute('height', barH);
    bgRect.setAttribute('rx', '4');
    bgRect.setAttribute('fill', 'rgba(15,23,42,0.06)');
    svg.appendChild(bgRect);

    // Bar
    var rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    rect.setAttribute('x', labelW);
    rect.setAttribute('y', y);
    rect.setAttribute('width', Math.max(w, 2));
    rect.setAttribute('height', barH);
    rect.setAttribute('rx', '4');
    rect.setAttribute('fill', color);
    rect.setAttribute('opacity', '1');
    svg.appendChild(rect);

    // Value
    var valText = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    valText.setAttribute('x', labelW + barAreaW + 8);
    valText.setAttribute('y', y + barH / 2 + 4);
    valText.setAttribute('fill', '#0B0E14');
    valText.setAttribute('font-size', '12');
    valText.setAttribute('font-weight', '600');
    valText.setAttribute('font-family', "'JetBrains Mono', monospace");
    valText.textContent = d.value.toLocaleString();
    svg.appendChild(valText);
  }

  container.appendChild(svg);
}

/**
 * Render a donut/pie chart into the given container element.
 * @param {HTMLElement} container
 * @param {Array<{label: string, value: number, color: string}>} data
 */
function renderPieChart(container, data) {
  container.innerHTML = '';
  if (!data || data.length === 0) {
    container.innerHTML = '<span style="color:#64748b;font-size:12px">' + noDataLabel() + '</span>';
    return;
  }

  var total = data.reduce(function(s, d) { return s + d.value; }, 0);
  if (total === 0) {
    container.innerHTML = '<span style="color:#64748b;font-size:12px">' + noDataLabel() + '</span>';
    return;
  }

  var size = 200;
  var cx = size / 2;
  var cy = size / 2;
  var r = 70;
  var innerR = 45;

  var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.setAttribute('viewBox', '0 0 ' + size + ' ' + size);

  var startAngle = -Math.PI / 2;
  for (var i = 0; i < data.length; i++) {
    var d = data[i];
    var angle = (d.value / total) * 2 * Math.PI;
    var endAngle = startAngle + angle;
    var largeArc = angle > Math.PI ? 1 : 0;

    var x1 = cx + r * Math.cos(startAngle);
    var y1 = cy + r * Math.sin(startAngle);
    var x2 = cx + r * Math.cos(endAngle);
    var y2 = cy + r * Math.sin(endAngle);
    var ix1 = cx + innerR * Math.cos(endAngle);
    var iy1 = cy + innerR * Math.sin(endAngle);
    var ix2 = cx + innerR * Math.cos(startAngle);
    var iy2 = cy + innerR * Math.sin(startAngle);

    var path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    var pathD = 'M ' + x1 + ' ' + y1 +
      ' A ' + r + ' ' + r + ' 0 ' + largeArc + ' 1 ' + x2 + ' ' + y2 +
      ' L ' + ix1 + ' ' + iy1 +
      ' A ' + innerR + ' ' + innerR + ' 0 ' + largeArc + ' 0 ' + ix2 + ' ' + iy2 +
      ' Z';
    path.setAttribute('d', pathD);
    path.setAttribute('fill', d.color);
    path.setAttribute('opacity', '0.85');
    svg.appendChild(path);

    startAngle = endAngle;
  }

  container.appendChild(svg);
}

function truncate(str, max) {
  if (!str) return '';
  return str.length > max ? str.substring(0, max - 1) + '\u2026' : str;
}

// Chrome label for empty charts. Routes through dashboard.js's t() if present
// (loaded as a plain script), otherwise falls back to English.
function noDataLabel() {
  return (typeof window !== 'undefined' && window.aifwT) ? window.aifwT('no_data') : 'No data';
}
