export const NODE_WIDTH = 224;
export const NODE_HEIGHT = 76;
const SUB_COL_GAP = 36;
const LAYER_GAP = 120;
const ROW_GAP = 22;
const MAX_ROWS_PER_SUBCOL = 7;

const ENTITY_TYPES = new Set([
  'phone',
  'email',
  'upi_id',
  'bank_account',
  'domain',
  'url',
  'ip_address',
  'impersonated_organization',
  'crypto_wallet',
]);

function getLayerIndex(node) {
  if (node.type === 'investigation') return 0;
  if (ENTITY_TYPES.has(node.type)) return 1;
  if (node.type === 'historical_incident' || node.type === 'related_investigation') {
    return 2;
  }
  return 1;
}

/**
 * Deterministic overlap-free layered layout.
 * Wraps dense layers into compact sub-columns so Overview graphs stay close to
 * widescreen canvas proportions and Fit View keeps nodes readable.
 */
export function computeThreatGraphLayout(rawNodes = [], rawEdges = []) {
  if (!Array.isArray(rawNodes) || rawNodes.length === 0) {
    return [];
  }

  const layers = new Map([
    [0, []],
    [1, []],
    [2, []],
  ]);

  for (const node of rawNodes) {
    layers.get(getLayerIndex(node)).push(node);
  }

  const degreeMap = new Map();
  const neighborMap = new Map();
  for (const node of rawNodes) {
    degreeMap.set(node.id, 0);
    neighborMap.set(node.id, []);
  }
  for (const edge of rawEdges) {
    degreeMap.set(edge.source, (degreeMap.get(edge.source) || 0) + 1);
    degreeMap.set(edge.target, (degreeMap.get(edge.target) || 0) + 1);
    if (neighborMap.has(edge.source)) neighborMap.get(edge.source).push(edge.target);
    if (neighborMap.has(edge.target)) neighborMap.get(edge.target).push(edge.source);
  }

  layers.get(0).sort((a, b) => {
    const aCurrent = a.metadata?.isCurrent ? 1 : 0;
    const bCurrent = b.metadata?.isCurrent ? 1 : 0;
    if (aCurrent !== bCurrent) return bCurrent - aCurrent;
    return (degreeMap.get(b.id) || 0) - (degreeMap.get(a.id) || 0);
  });

  const yPitch = NODE_HEIGHT + ROW_GAP;
  const subColPitch = NODE_WIDTH + SUB_COL_GAP;

  function getSubColCount(nodeCount) {
    if (nodeCount <= MAX_ROWS_PER_SUBCOL) return 1;
    return Math.ceil(nodeCount / MAX_ROWS_PER_SUBCOL);
  }

  function getLayerMaxRows(nodeCount) {
    const subCols = getSubColCount(nodeCount);
    return Math.ceil(nodeCount / subCols);
  }

  const maxRowsAcrossLayers = Math.max(
    getLayerMaxRows(layers.get(0).length),
    getLayerMaxRows(layers.get(1).length),
    getLayerMaxRows(layers.get(2).length),
    1
  );
  const totalCanvasHeight = maxRowsAcrossLayers * yPitch - ROW_GAP;

  const posByNodeId = new Map();

  function placeLayer(layerNodes, startX) {
    if (layerNodes.length === 0) return startX;
    const subCols = getSubColCount(layerNodes.length);
    const rowsPerCol = Math.ceil(layerNodes.length / subCols);

    for (let col = 0; col < subCols; col += 1) {
      const slice = layerNodes.slice(col * rowsPerCol, (col + 1) * rowsPerCol);
      const colHeight = slice.length * yPitch - ROW_GAP;
      const startY = Math.max(24, Math.round((totalCanvasHeight - colHeight) / 2) + 24);
      const x = startX + col * subColPitch;

      slice.forEach((node, rowIdx) => {
        posByNodeId.set(node.id, {
          x,
          y: startY + rowIdx * yPitch,
        });
      });
    }

    return startX + subCols * NODE_WIDTH + (subCols - 1) * SUB_COL_GAP + LAYER_GAP;
  }

  let cursorX = 40;
  cursorX = placeLayer(layers.get(0), cursorX);

  for (const layerIndex of [1, 2]) {
    const colNodes = layers.get(layerIndex);
    colNodes.sort((a, b) => {
      const aNeighbors = (neighborMap.get(a.id) || []).filter((id) => posByNodeId.has(id));
      const bNeighbors = (neighborMap.get(b.id) || []).filter((id) => posByNodeId.has(id));
      const aAvg =
        aNeighbors.length > 0
          ? aNeighbors.reduce((sum, id) => sum + posByNodeId.get(id).y, 0) / aNeighbors.length
          : Number.MAX_SAFE_INTEGER;
      const bAvg =
        bNeighbors.length > 0
          ? bNeighbors.reduce((sum, id) => sum + posByNodeId.get(id).y, 0) / bNeighbors.length
          : Number.MAX_SAFE_INTEGER;
      if (aAvg !== bAvg) return aAvg - bAvg;
      return (degreeMap.get(b.id) || 0) - (degreeMap.get(a.id) || 0);
    });
    cursorX = placeLayer(colNodes, cursorX);
  }

  return rawNodes.map((node) => ({
    ...node,
    position: posByNodeId.get(node.id) ?? { x: 40, y: 40 },
  }));
}
