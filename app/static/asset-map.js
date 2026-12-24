// WebGL renderer for the asset map. Loaded on demand by map-ui.js.
import * as THREE from './vendor/three/three.module.min.js';
import {OrbitControls} from './vendor/three/OrbitControls.js';
import {STATUS, layout, signature} from './map-model.js';

const FOV = 42;

export function createAssetMap(container, {mini = false, onSelect = () => {}, onLost = () => {}, onRotate = () => {}} = {}) {
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const renderer = new THREE.WebGLRenderer({antialias: true, alpha: true, powerPreference: 'low-power'});
  const canvas = renderer.domElement;
  canvas.setAttribute('aria-hidden', 'true');
  const labelLayer = document.createElement('div');
  labelLayer.className = 'map-labels';
  labelLayer.setAttribute('aria-hidden', 'true');
  container.append(canvas, labelLayer);

  const scene = new THREE.Scene(), camera = new THREE.PerspectiveCamera(FOV, 1, .1, 2000);
  scene.fog = new THREE.Fog(0, 1, 100);
  scene.add(camera);
  const ambient = new THREE.HemisphereLight(0xffffff, 0x8899aa, 1.9), key = new THREE.DirectionalLight(0xffffff, 1.7);
  key.position.set(-4, 7, 5); camera.add(key); scene.add(ambient);
  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = !reduced.matches;
  controls.autoRotate = !reduced.matches; controls.autoRotateSpeed = mini ? .7 : .45;
  if (mini) { controls.enabled = false; canvas.style.touchAction = 'auto'; }

  const accentMaterial = new THREE.MeshLambertMaterial();
  const core = new THREE.Mesh(new THREE.IcosahedronGeometry(1.25, 1), accentMaterial);
  const shell = new THREE.Mesh(new THREE.IcosahedronGeometry(2.3, 1), new THREE.MeshBasicMaterial({wireframe: true, transparent: true, opacity: .32}));
  const orbit = new THREE.LineLoop(new THREE.BufferGeometry().setFromPoints(Array.from({length: 160}, (_, i) => new THREE.Vector3(Math.cos(i / 80 * Math.PI), 0, Math.sin(i / 80 * Math.PI)))), new THREE.LineBasicMaterial({transparent: true, opacity: .55}));
  const cursor = new THREE.Mesh(new THREE.RingGeometry(1.35, 1.5, 48), new THREE.MeshBasicMaterial({side: THREE.DoubleSide, depthTest: false, transparent: true}));
  cursor.visible = false; cursor.renderOrder = 3;
  scene.add(core, shell, orbit, cursor);

  let hostMesh, hubMesh, haloMesh, links, capacity = 0;
  function allocate(count) {
    if (hostMesh && count <= capacity) return;
    capacity = Math.max(256, 2 ** Math.ceil(Math.log2(count)));
    for (const mesh of [hostMesh, hubMesh, haloMesh, links]) if (mesh) { scene.remove(mesh); mesh.geometry.dispose(); mesh.material.dispose(); mesh.dispose?.(); }
    hostMesh = new THREE.InstancedMesh(new THREE.IcosahedronGeometry(1, capacity > 1024 ? 1 : 2), new THREE.MeshLambertMaterial(), capacity);
    hostMesh.instanceColor = new THREE.InstancedBufferAttribute(new Float32Array(capacity * 3), 3);
    hubMesh = new THREE.InstancedMesh(new THREE.OctahedronGeometry(.42), accentMaterial.clone(), capacity);
    haloMesh = new THREE.InstancedMesh(new THREE.RingGeometry(1.45, 1.75, 32), new THREE.MeshBasicMaterial({side: THREE.DoubleSide, transparent: true, opacity: .95}), capacity);
    const geometry = new THREE.BufferGeometry();
    geometry.setAttribute('position', new THREE.BufferAttribute(new Float32Array(capacity * 2 * 6), 3));
    links = new THREE.LineSegments(geometry, new THREE.LineBasicMaterial({transparent: true}));
    for (const mesh of [hostMesh, hubMesh, haloMesh, links]) { mesh.frustumCulled = false; scene.add(mesh); }
    applyTheme();
  }

  const colors = {}, nodes = new Map(), hubs = new Map();
  let list = [], hubList = [], plan = null, planKey = '', model = null, visible = null;
  let selected = null, hovered = null, goal = null, touched = false, settled = false, dirty = true;
  let width = 1, height = 1, frameId = 0, last = 0, onScreen = false, pointer = null, pressed = null;

  function applyTheme() {
    const style = getComputedStyle(document.documentElement), read = name => new THREE.Color(style.getPropertyValue(name).trim() || '#888888');
    for (const [, name] of Object.values(STATUS)) colors[name] = read(name);
    colors.surface = read('--map-bg'); colors.accent = read('--accent'); colors.link = read('--map-link'); colors.finding = read('--map-finding');
    scene.fog.color.copy(colors.surface);
    accentMaterial.color.copy(colors.accent);
    shell.material.color.copy(colors.accent); cursor.material.color.copy(colors.accent); orbit.material.color.copy(colors.link);
    if (hostMesh) { hubMesh.material.color.copy(colors.accent); haloMesh.material.color.copy(colors.finding); links.material.color.copy(colors.link); }
    list.forEach(paint);
    settled = false; dirty = true;
  }
  function paint(node) {
    node.shown = !visible || visible.has(node.id);
    const color = colors[(STATUS[node.host.status] || STATUS.not_checked)[1]];
    node.toColor.copy(color);
    if (!node.shown) node.toColor.lerp(colors.surface, .78);
    const quiet = plan?.anchors && !node.host.score;
    node.toScale = (quiet ? .2 : .36 + Math.min(.6, node.host.score / 100)) * (node.shown ? 1 : .5);
  }

  function update(nextModel, nextVisible) {
    model = nextModel; visible = nextVisible; allocate(model.hosts.length);
    const nextKey = signature(model), changed = nextKey !== planKey;
    if (changed) { plan = layout(model); planKey = nextKey; }
    const seen = new Set();
    list = model.hosts.map(host => {
      let node = nodes.get(host.id);
      if (!node) {
        node = {id: host.id, pos: new THREE.Vector3(), to: new THREE.Vector3(), scale: 0, color: new THREE.Color(), toColor: new THREE.Color(), fresh: true};
        nodes.set(host.id, node);
      }
      node.host = host; seen.add(host.id);
      if (changed) node.to.fromArray(plan.positions.get(host.id));
      paint(node);
      if (node.fresh) { node.color.copy(node.toColor); node.fresh = false; }
      return node;
    });
    for (const id of nodes.keys()) if (!seen.has(id)) nodes.delete(id);
    if (changed) {
      const old = new Map(hubs); hubs.clear();
      hubList = plan.hubs.map(h => {
        const hub = {...h, id: h.key, pos: old.get(h.key)?.pos || new THREE.Vector3(), to: new THREE.Vector3().fromArray(h.pos)};
        hubs.set(h.key, hub); return hub;
      });
      core.scale.setScalar(plan.anchors ? .55 : 1); shell.scale.setScalar(plan.anchors ? .8 : 1);
      orbit.visible = !!plan.ring; orbit.scale.setScalar(Math.max(.01, plan.ring - 1));
      links.material.opacity = Math.max(.16, Math.min(.6, 9 / Math.sqrt(list.length)));
      if (!touched) fit();
    }
    if (selected && !nodes.has(selected.id) && !hubs.has(selected.id)) selected = null;
    else if (selected) selected = selected.host ? nodes.get(selected.id) : hubs.get(selected.id);
    hovered = null; settled = false; dirty = true;
    wake();
  }

  function overviewDistance() {
    const half = THREE.MathUtils.degToRad(FOV / 2), narrow = Math.min(half, Math.atan(Math.tan(half) * camera.aspect));
    return (plan?.radius || 10) / Math.sin(narrow) * (mini ? .86 : .92);
  }
  function fly(target, distance, instant) {
    const direction = camera.position.clone().sub(controls.target);
    if (direction.lengthSq() < .01) direction.set(.35, .42, 1);
    if (target.lengthSq() < .01) {
      // Overview: keep the current heading, look down on the priority disc, across the clusters.
      const flat = Math.hypot(direction.x, direction.z) || 1;
      direction.set(direction.x / flat, plan?.anchors ? 1.05 : .4, direction.z / flat);
    }
    goal = {target: target.clone(), position: target.clone().add(direction.setLength(distance))};
    if (instant || reduced.matches) { controls.target.copy(goal.target); camera.position.copy(goal.position); goal = null; }
    dirty = true; wake();
  }
  let placed = false;
  function fit() { controls.maxDistance = overviewDistance() * 2.2; fly(new THREE.Vector3(), overviewDistance(), !placed); placed = true; }

  function step(k, now) {
    let motion = 0;
    if (!settled) {
      for (const node of list) {
        motion = Math.max(motion, node.pos.distanceToSquared(node.to), Math.abs(node.toScale - node.scale));
        node.pos.lerp(node.to, k); node.scale += (node.toScale - node.scale) * k; node.color.lerp(node.toColor, k);
        motion = Math.max(motion, Math.abs(node.color.r - node.toColor.r) + Math.abs(node.color.g - node.toColor.g));
      }
      for (const hub of hubList) { motion = Math.max(motion, hub.pos.distanceToSquared(hub.to)); hub.pos.lerp(hub.to, k); }
    }
    const pulse = reduced.matches ? 1 : 1 + .2 * Math.sin(now / 260), array = hostMesh.instanceMatrix.array;
    let pulsing = false, halos = 0, written = false;
    list.forEach((node, i) => {
      const live = node.host.isNew && node.shown;
      if (node.host.level === 'high' && node.shown) haloMesh.setMatrixAt(halos++, matrix.compose(node.pos, camera.quaternion, scaleVector.setScalar(node.scale)));
      if (settled && (!live || reduced.matches)) return;
      written = true;
      const size = node.scale * (live ? pulse : 1), o = i * 16;
      pulsing ||= live && !reduced.matches;
      array.fill(0, o, o + 16);
      array[o] = array[o + 5] = array[o + 10] = size; array[o + 15] = 1;
      node.pos.toArray(array, o + 12);
      node.color.toArray(hostMesh.instanceColor.array, i * 3);
    });
    hostMesh.count = list.length; haloMesh.count = halos;
    haloMesh.instanceMatrix.needsUpdate = true;
    if (written) hostMesh.instanceMatrix.needsUpdate = true;
    if (!settled) hostMesh.instanceColor.needsUpdate = true;
    if (!settled) {
      const line = links.geometry.attributes.position; let o = 0;
      const join = (a, b) => { a.toArray(line.array, o); b.toArray(line.array, o + 3); o += 6; };
      hubList.forEach((hub, i) => { hubMesh.setMatrixAt(i, matrix.makeTranslation(hub.pos)); join(origin, hub.pos); });
      for (const node of list) if (node.shown && node.host.key !== null) join(plan.anchors ? anchor.fromArray(plan.anchors.get(node.id)) : hubs.get(node.host.key)?.pos || origin, node.pos);
      hubMesh.count = hubList.length; hubMesh.instanceMatrix.needsUpdate = true;
      line.needsUpdate = true; links.geometry.setDrawRange(0, o / 3);
      if (motion < 1e-4) settled = true;
    }
    return pulsing || !settled;
  }
  const matrix = new THREE.Matrix4(), scaleVector = new THREE.Vector3(), origin = new THREE.Vector3(), anchor = new THREE.Vector3(), projected = new THREE.Vector3();

  function project(pos, radius) {
    const distance = pos.distanceTo(camera.position);
    projected.copy(pos).project(camera);
    if (projected.z > 1 || projected.z < -1) return null;
    return {x: (projected.x + 1) / 2 * width, y: (1 - projected.y) / 2 * height, r: radius / (distance * Math.tan(THREE.MathUtils.degToRad(FOV / 2))) * height / 2, distance};
  }
  function pick(x, y, slack) {
    const reach = camera.position.distanceTo(controls.target); let best = null, bestScore = Infinity;
    const test = (item, radius) => {
      const p = project(item.pos, radius); if (!p) return;
      const limit = Math.max(slack, p.r), d = Math.hypot(p.x - x, p.y - y);
      if (d > limit) return;
      const score = d / limit + p.distance / reach; if (score < bestScore) { bestScore = score; best = item; }
    };
    for (const node of list) if (node.shown) test(node, node.scale);
    for (const hub of hubList) test(hub, .42);
    return best;
  }

  const pool = [];
  function drawLabels() {
    const wanted = [], add = (text, pos, radius, kind) => { const p = project(pos, radius); if (p) wanted.push({...p, text, kind}); };
    if (selected) add(selected.host ? selected.id : `${selected.key} · ${selected.count}`, selected.pos, selected.scale || .5, 'strong');
    if (hovered && hovered !== selected) add(hovered.host ? hovered.id : `${hovered.key} · ${hovered.count}`, hovered.pos, hovered.scale || .5, 'strong');
    if (model) add(model.domain, origin, 2.3, 'root');
    for (const hub of hubList.slice(0, mini ? 3 : 9)) add(`${hub.key} · ${hub.count}`, hub.pos, .5, 'hub');
    const near = 2 * height / (18 * Math.tan(THREE.MathUtils.degToRad(FOV / 2)));
    if (!mini) list.filter(n => n.shown && n.pos.distanceToSquared(camera.position) < near * near).map(n => ({n, p: project(n.pos, n.scale)})).filter(({p}) => p && p.r > 9 && p.x > 0 && p.x < width && p.y > 0 && p.y < height)
      .sort((a, b) => b.p.r - a.p.r).slice(0, 16).forEach(({n, p}) => wanted.push({...p, text: n.id, kind: ''}));
    const boxes = [], used = new Set(); let index = 0;
    for (const item of wanted) {
      const w = item.text.length * 7.3 + 14, box = {l: item.x - w / 2, r: item.x + w / 2, t: item.y + item.r + 4, b: item.y + item.r + 26};
      if (used.has(item.text) || boxes.some(b => box.l < b.r && box.r > b.l && box.t < b.b && box.b > b.t)) continue;
      boxes.push(box); used.add(item.text);
      const el = pool[index] || (pool[index] = labelLayer.appendChild(document.createElement('span'))); index++;
      if (el.textContent !== item.text) el.textContent = item.text;
      el.className = item.kind; el.hidden = false;
      el.style.transform = `translate(${item.x.toFixed(1)}px,${box.t.toFixed(1)}px) translateX(-50%)`;
    }
    for (; index < pool.length; index++) pool[index].hidden = true;
  }

  function frame(now) {
    frameId = 0;
    if (!onScreen || document.hidden || !hostMesh) return;
    const dt = Math.min(.05, (now - last) / 1000 || .016), k = reduced.matches ? 1 : 1 - Math.exp(-dt * 5); last = now;
    if (goal) {
      controls.target.lerp(goal.target, k); camera.position.lerp(goal.position, k); dirty = true;
      if (camera.position.distanceTo(goal.position) < .05) goal = null;
    }
    if (controls.update(dt)) dirty = true;
    if (!pressed && pointer) { const next = pick(pointer.x, pointer.y, 8); if (next !== hovered) { hovered = next; canvas.style.cursor = next ? 'pointer' : 'grab'; dirty = true; } }
    const animated = step(k, now);
    if (dirty || animated) {
      const distance = camera.position.distanceTo(controls.target), depth = plan?.radius || 10;
      scene.fog.near = distance * .8; scene.fog.far = distance + depth * 2.8;
      if (!reduced.matches) shell.rotation.y = now / 9000;
      cursor.visible = !!selected;
      if (selected) { cursor.position.copy(selected.pos); cursor.quaternion.copy(camera.quaternion); cursor.scale.setScalar((selected.scale || .5) * 1.5); }
      renderer.render(scene, camera); drawLabels(); dirty = false;
    }
    frameId = requestAnimationFrame(frame);
  }
  function wake() { if (!frameId && onScreen && !document.hidden) { last = performance.now(); frameId = requestAnimationFrame(frame); } }

  function choose(item, notify = true) {
    selected = item || null; dirty = true;
    if (item) {
      setRotate(false); touched = true;
      fly(item.to, item.host ? 9 : Math.max(11, item.r * 4.5));
    }
    if (notify) onSelect(item ? (item.host ? {type: 'host', id: item.id} : {type: 'cluster', id: item.key}) : null);
    wake();
  }
  function setRotate(on) { controls.autoRotate = on; dirty = true; onRotate(on); }

  if (!mini) {
    controls.addEventListener('start', () => { touched = true; goal = null; if (controls.autoRotate) setRotate(false); });
    const local = e => { const box = canvas.getBoundingClientRect(); return {x: e.clientX - box.left, y: e.clientY - box.top}; };
    canvas.addEventListener('pointermove', e => { if (e.pointerType !== 'touch') pointer = local(e); });
    canvas.addEventListener('pointerleave', () => { pointer = null; if (hovered) { hovered = null; dirty = true; } });
    canvas.addEventListener('pointerdown', e => { pressed = {...local(e), id: e.pointerId}; });
    canvas.addEventListener('pointercancel', () => { pressed = null; });
    canvas.addEventListener('pointerup', e => {
      const at = local(e), start = pressed; pressed = null;
      if (!start || e.button !== 0 || start.id !== e.pointerId || Math.hypot(at.x - start.x, at.y - start.y) > 5) return;
      const item = pick(at.x, at.y, e.pointerType === 'touch' ? 18 : 8);
      if (item) choose(item); else if (selected) { selected = null; dirty = true; onSelect(null); }
    });
  }
  new ResizeObserver(() => {
    const box = container.getBoundingClientRect(); if (!box.width || !box.height) return;
    width = box.width; height = box.height;
    renderer.setPixelRatio(Math.min(devicePixelRatio, 2)); renderer.setSize(width, height);
    camera.aspect = width / height; camera.updateProjectionMatrix();
    if (!touched && plan) { placed = false; fit(); }
    dirty = true; wake();
  }).observe(container);
  // Hidden tabs and pages stop intersecting, which pauses rendering.
  new IntersectionObserver(entries => { onScreen = entries.at(-1).isIntersecting; dirty = true; wake(); }).observe(container);
  document.addEventListener('visibilitychange', wake);
  new MutationObserver(() => { applyTheme(); wake(); }).observe(document.documentElement, {attributeFilter: ['data-theme']});
  canvas.addEventListener('webglcontextlost', e => { e.preventDefault(); onScreen = false; onLost(); });
  applyTheme();

  return {
    update,
    selectHost: id => { if (nodes.has(id)) choose(nodes.get(id), false); },
    selectCluster: id => { if (hubs.has(id)) choose(hubs.get(id), false); },
    clear() { selected = null; dirty = true; },
    reset() { touched = false; selected = null; fit(); },
    zoom(factor) {
      touched = true;
      const offset = (goal?.position || camera.position).clone().sub(goal?.target || controls.target);
      fly((goal?.target || controls.target).clone(), THREE.MathUtils.clamp(offset.length() * factor, 4, controls.maxDistance));
    },
    setRotate,
    // Used by the smoke test to click a real node.
    screenPosition(id) { const node = nodes.get(id); return node ? project(node.pos, node.scale) : null; }
  };
}
