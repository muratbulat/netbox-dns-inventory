/*
 * NetBox DNS Inventory: topology tab.
 *
 * Draws the graph of the page with the vendored Cytoscape.js and loads further hops from the REST endpoint when a
 * node is selected. The tables of the page (nodes, relationships) are the accessible equivalent of the canvas: this
 * script keeps them in step with the canvas, and their "Expand" buttons work without the canvas.
 *
 * No inline script, no eval, no external request: the data comes from the JSON script tag "dnsinv-topology-data",
 * every server-provided text is inserted with textContent, colours are read from NetBox's theme variables.
 */
(function () {
  'use strict';

  var dataElement = document.getElementById('dnsinv-topology-data');
  var container = document.getElementById('dnsinv-graph');
  var nodesBody = document.querySelector('#dnsinv-nodes tbody');
  var edgesBody = document.querySelector('#dnsinv-edges tbody');
  if (!dataElement || !container || !nodesBody || !edgesBody) {
    return;
  }

  var config = JSON.parse(dataElement.textContent);
  var strings = config.strings;
  var statusElement = document.getElementById('dnsinv-topology-status');
  var MAX_CLIENT_NODES = 1000;

  var known = {};      // node id -> distance from the page's object
  var knownEdges = {}; // edge id -> true
  var cy = null;

  function say(text) {
    if (statusElement) {
      statusElement.textContent = text;
    }
  }

  function format(template, values) {
    return template.replace(/%\((\w+)\)s/g, function (match, key) {
      return Object.prototype.hasOwnProperty.call(values, key) ? String(values[key]) : match;
    });
  }

  function cssVar(name, fallback) {
    var value = getComputedStyle(document.documentElement).getPropertyValue(name);
    return value && value.trim() ? value.trim() : fallback;
  }

  // ---- styling: NetBox theme variables, re-read when the colour mode changes ------------------------------------
  var SHAPES = {
    rrset: 'round-rectangle',
    ipaddress: 'ellipse',
    vm: 'hexagon',
    device: 'barrel',
    lb_vip: 'diamond',
    address: 'ellipse',
    name: 'tag'
  };

  function colours() {
    var text = cssVar('--tblr-body-color', '#1d273b');
    return {
      text: text,
      surface: cssVar('--tblr-bg-surface', '#ffffff'),
      line: cssVar('--tblr-secondary', '#667382'),
      rrset: cssVar('--tblr-blue', '#206bc4'),
      ipaddress: cssVar('--tblr-green', '#2fb344'),
      vm: cssVar('--tblr-cyan', '#17a2b8'),
      device: cssVar('--tblr-orange', '#f76707'),
      lb_vip: cssVar('--tblr-purple', '#ae3ec9'),
      address: cssVar('--tblr-gray-500', '#667382'),
      name: cssVar('--tblr-gray-500', '#667382')
    };
  }

  function stylesheet() {
    var c = colours();
    var rules = [
      {
        selector: 'node',
        style: {
          'label': 'data(label)',
          'font-size': 12,
          'color': c.text,
          'text-valign': 'bottom',
          'text-margin-y': 4,
          'text-wrap': 'ellipsis',
          'text-max-width': 150,
          'text-background-color': c.surface,
          'text-background-opacity': 0.9,
          'text-background-padding': 2,
          'border-width': 2,
          'border-color': c.text,
          'width': 28,
          'height': 28
        }
      },
      {
        selector: 'edge',
        style: {
          'width': 2,
          'line-color': c.line,
          'target-arrow-color': c.line,
          'target-arrow-shape': 'triangle',
          'curve-style': 'bezier',
          'label': '',
          'font-size': 11,
          'color': c.text,
          'text-background-color': c.surface,
          'text-background-opacity': 0.9,
          'text-background-padding': 1,
          'text-rotation': 'autorotate'
        }
      },
      { selector: 'edge.dnsinv-hover', style: { 'label': 'data(label)', 'width': 3 } },
      { selector: 'node[?expandable]', style: { 'cursor': 'pointer' } },
      { selector: 'node[?anchor]', style: { 'border-width': 5, 'width': 36, 'height': 36 } },
      { selector: 'node[?vip]', style: { 'border-style': 'double', 'border-width': 5 } }
    ];
    Object.keys(SHAPES).forEach(function (type) {
      rules.push({
        selector: 'node[type = "' + type + '"]',
        style: { 'shape': SHAPES[type], 'background-color': c[type] }
      });
    });
    return rules;
  }

  // ---- tables ---------------------------------------------------------------------------------------------------
  function element(tag, className, text) {
    var el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text !== undefined && text !== null) {
      el.textContent = text;
    }
    return el;
  }

  function vipBadge(vip) {
    // The same markup as netbox_dns_inventory.ui.vip_badge_html, so that a VIP badge looks the same everywhere.
    var badge = element(vip.url ? 'a' : 'span', strings.vip_class + (vip.url ? ' text-decoration-none' : ''));
    if (vip.url) {
      badge.setAttribute('href', vip.url);
    }
    badge.setAttribute('title', vip.title);
    badge.setAttribute('data-dnsinv-vip', '1');
    var icon = element('i', 'mdi mdi-lan-connect');
    icon.setAttribute('aria-hidden', 'true');
    badge.appendChild(icon);
    badge.appendChild(document.createTextNode(' ' + vip.label));
    return badge;
  }

  function nodeRow(node, distance) {
    var row = document.createElement('tr');
    row.setAttribute('data-node-id', node.id);
    var head = element('th');
    head.setAttribute('scope', 'row');
    if (node.url) {
      var link = element('a', '', node.label);
      link.setAttribute('href', node.url);
      head.appendChild(link);
    } else {
      head.textContent = node.label;
    }
    row.appendChild(head);
    row.appendChild(element('td', '', node.type_label));
    row.appendChild(element('td', '', node.detail));
    var vipCell = element('td');
    if (node.vip) {
      vipCell.appendChild(vipBadge(node.vip));
    }
    row.appendChild(vipCell);
    row.appendChild(element('td', 'text-end', distance));
    var actions = element('td');
    if (node.expandable) {
      var button = element('button', 'btn btn-sm btn-outline-secondary', strings.expand_button);
      button.setAttribute('type', 'button');
      button.setAttribute('data-dnsinv-expand', node.id);
      button.setAttribute('data-dnsinv-name', node.label);
      button.setAttribute('aria-label', format(strings.expand, { name: node.label }));
      actions.appendChild(button);
    }
    row.appendChild(actions);
    return row;
  }

  var labels = {}; // node id -> {label, type_label}

  function edgeRow(edge) {
    var row = document.createElement('tr');
    [edge.source, edge.target].forEach(function (id, index) {
      if (index === 1) {
        row.appendChild(element('td', '', edge.label));
      }
      var cell = element('td', '', labels[id].label + ' ');
      cell.appendChild(element('span', 'text-body-secondary', '(' + labels[id].type_label + ')'));
      row.appendChild(cell);
    });
    return row;
  }

  function updateCounts() {
    var nodeCount = document.getElementById('dnsinv-node-count');
    var edgeCount = document.getElementById('dnsinv-edge-count');
    if (nodeCount) {
      nodeCount.textContent = String(Object.keys(known).length);
    }
    if (edgeCount) {
      edgeCount.textContent = String(Object.keys(knownEdges).length);
    }
  }

  // ---- merging a payload into tables and canvas -----------------------------------------------------------------
  function merge(payload, baseDistance, anchorId, tablesRendered) {
    var addedNodes = 0;
    var addedEdges = 0;
    var elements = [];
    payload.nodes.forEach(function (node) {
      labels[node.id] = { label: node.label, type_label: node.type_label };
      if (Object.prototype.hasOwnProperty.call(known, node.id)) {
        return;
      }
      if (Object.keys(known).length >= MAX_CLIENT_NODES) {
        say(strings.truncated);
        return;
      }
      var distance = baseDistance + node.distance;
      known[node.id] = distance;
      addedNodes += 1;
      if (!tablesRendered) {
        nodesBody.appendChild(nodeRow(node, distance));
      }
      elements.push({
        group: 'nodes',
        data: {
          id: node.id,
          label: node.label,
          type: node.type,
          expandable: node.expandable,
          vip: Boolean(node.vip),
          anchor: node.id === anchorId
        }
      });
    });
    payload.edges.forEach(function (edge) {
      if (knownEdges[edge.id] || !known.hasOwnProperty(edge.source) || !known.hasOwnProperty(edge.target)) {
        return;
      }
      knownEdges[edge.id] = true;
      addedEdges += 1;
      if (!tablesRendered) {
        var placeholder = edgesBody.querySelector('[data-dnsinv-empty]');
        if (placeholder) {
          placeholder.remove();
        }
        edgesBody.appendChild(edgeRow(edge));
      }
      elements.push({
        group: 'edges',
        data: { id: edge.id, source: edge.source, target: edge.target, label: edge.label }
      });
    });
    if (cy && elements.length) {
      cy.add(elements);
      layout();
    }
    updateCounts();
    return { nodes: addedNodes, edges: addedEdges };
  }

  function layout() {
    cy.layout({
      name: 'breadthfirst',
      directed: true,
      roots: cy.nodes('[?anchor]'),
      spacingFactor: 1.3,
      animate: false,
      fit: true,
      padding: 24
    }).run();
  }

  // ---- expanding a node -------------------------------------------------------------------------------------------
  var pending = {};

  function expand(nodeId) {
    if (pending[nodeId]) {
      return;
    }
    var separator = nodeId.indexOf(':');
    var type = nodeId.slice(0, separator);
    var pk = nodeId.slice(separator + 1);
    var url = config.api_url + '?object_type=' + encodeURIComponent(type) +
      '&object_id=' + encodeURIComponent(pk) + '&depth=1';
    pending[nodeId] = true;
    fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (response) {
        if (!response.ok) {
          throw new Error(String(response.status));
        }
        return response.json();
      })
      .then(function (payload) {
        var added = merge(payload, known[nodeId] || 0, config.payload.anchor, false);
        if (payload.truncated) {
          say(strings.truncated);
        } else if (added.nodes === 0 && added.edges === 0) {
          say(strings.nothing_new);
        } else {
          say(format(strings.expanded, { added: added.nodes, edges: added.edges }));
        }
      })
      .catch(function () {
        say(strings.failed);
      })
      .then(function () {
        delete pending[nodeId];
      });
  }

  document.addEventListener('click', function (event) {
    var button = event.target.closest ? event.target.closest('[data-dnsinv-expand]') : null;
    if (button && nodesBody.contains(button)) {
      expand(button.getAttribute('data-dnsinv-expand'));
    }
  });

  // ---- start ------------------------------------------------------------------------------------------------------
  if (typeof window.cytoscape === 'function') {
    cy = window.cytoscape({
      container: container,
      elements: [],
      style: stylesheet(),
      userZoomingEnabled: true,
      boxSelectionEnabled: false,
      autoungrabify: true,
      minZoom: 0.2,
      maxZoom: 3
    });
    cy.on('tap', 'node', function (event) {
      var node = event.target;
      if (node.data('expandable')) {
        expand(node.id());
      }
    });
    // Relationship names are shown on hover; the relationships table lists all of them.
    cy.on('mouseover', 'edge', function (event) { event.target.addClass('dnsinv-hover'); });
    cy.on('mouseout', 'edge', function (event) { event.target.removeClass('dnsinv-hover'); });
    new MutationObserver(function () {
      cy.style(stylesheet());
    }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-bs-theme'] });
    container.setAttribute('data-dnsinv-ready', '1');
    // Read-only handle for the browser tests (they click nodes at their rendered position).
    window.dnsinvTopology = { cy: cy };
  } else {
    say(strings.no_script);
  }
  // The server rendered the tables of the first graph; the script only draws it.
  merge(config.payload, 0, config.payload.anchor, true);
}());
