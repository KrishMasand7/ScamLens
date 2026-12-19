import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  AlertCircle,
  Hand,
  Info,
  Maximize2,
  Mouse,
  Network,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  Search,
  Share2,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { SectionHeader } from '@/components/ui/SectionHeader';
import { Card, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { ThreatGraphNode } from '@/components/graph/ThreatGraphNode';
import { GraphNodeInspector } from '@/components/graph/GraphNodeInspector';
import {
  FILTER_CATEGORIES,
  getNodeTypeConfig,
} from '@/constants/graphNodeConfig';
import { computeThreatGraphLayout } from '@/utils/graphLayout';
import { fetchGraphOverview, fetchInvestigationGraph } from '@/services/graphService';
import { fetchInvestigations } from '@/services/investigationService';
import { cn } from '@/utils/cn';

const NODE_TYPES = { threatNode: ThreatGraphNode };

function ThreatGraphCanvas() {
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedParam = searchParams.get('investigation') || 'overview';

  const [investigationsList, setInvestigationsList] = useState([]);
  const [graphData, setGraphData] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState('');

  const [searchText, setSearchText] = useState('');
  const [enabledCategories, setEnabledCategories] = useState(() =>
    new Set(FILTER_CATEGORIES.map((c) => c.key))
  );
  const [showLegend, setShowLegend] = useState(true);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [zoomPercent, setZoomPercent] = useState(100);
  const [trackpadPanMode, setTrackpadPanMode] = useState(true);
  const isInspectorOpen = Boolean(selectedNodeId);

  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const { fitView, setCenter, zoomIn, zoomOut, getZoom } = useReactFlow();

  useEffect(() => {
    let active = true;
    fetchInvestigations({ page: 1, limit: 50, sortBy: 'date', sortOrder: 'desc' })
      .then((res) => {
        if (!active) return;
        setInvestigationsList(Array.isArray(res?.data?.items) ? res.data.items : []);
      })
      .catch(() => {
        // Dropdown still retains Overview even if list lookup fails
      });
    return () => {
      active = false;
    };
  }, []);

  const loadGraph = useCallback(async () => {
    setIsLoading(true);
    setError('');
    setSelectedNodeId(null);

    try {
      const response =
        selectedParam === 'overview'
          ? await fetchGraphOverview({ limit: 25 })
          : await fetchInvestigationGraph(selectedParam);
      setGraphData(response?.data || null);
    } catch (err) {
      setGraphData(null);
      setError(err?.message || 'Unable to load threat graph data right now.');
    } finally {
      setIsLoading(false);
    }
  }, [selectedParam]);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  const trimmedQuery = searchText.trim().toLowerCase();

  const applyLayoutAndFilters = useCallback(() => {
    const rawNodes = Array.isArray(graphData?.nodes) ? graphData.nodes : [];
    const rawEdges = Array.isArray(graphData?.edges) ? graphData.edges : [];

    const visibleRawNodes = rawNodes.filter((n) => {
      const cfg = getNodeTypeConfig(n.type);
      return enabledCategories.has(cfg.category);
    });
    const visibleIdSet = new Set(visibleRawNodes.map((n) => n.id));
    const visibleRawEdges = rawEdges.filter(
      (e) => visibleIdSet.has(e.source) && visibleIdSet.has(e.target)
    );

    const positioned = computeThreatGraphLayout(visibleRawNodes, visibleRawEdges);

    const flowNodes = positioned.map((node) => {
      const haystack = [
        node.label,
        node.value,
        node.type,
        node.metadata?.incidentTitle,
        node.metadata?.scamCategory,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

      return {
        id: node.id,
        type: 'threatNode',
        position: node.position,
        data: {
          nodeType: node.type,
          label: node.label,
          value: node.value,
          metadata: node.metadata,
          isSearchMatch: Boolean(trimmedQuery && haystack.includes(trimmedQuery)),
        },
      };
    });

    const flowEdges = visibleRawEdges.map((edge) => {
      const highlighted = Boolean(edge.isHighlighted || (edge.sharedCount || 1) > 1);
      const strokeColor =
        edge.relation === 'MATCHED_INCIDENT'
          ? '#F59E0B'
          : edge.relation === 'SHARES_ENTITY'
          ? '#A78BFA'
          : highlighted
          ? '#60A5FA'
          : '#475569';

      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label: edge.label,
        animated: edge.relation === 'SHARES_ENTITY',
        style: {
          stroke: strokeColor,
          strokeWidth: highlighted ? 2.5 : 1.5,
        },
        labelStyle: {
          fill: '#CBD5E1',
          fontSize: 10,
          fontFamily: 'JetBrains Mono, monospace',
        },
        labelBgStyle: {
          fill: '#090E1F',
          fillOpacity: 0.85,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: strokeColor,
          width: 14,
          height: 14,
        },
      };
    });

    setNodes(flowNodes);
    setEdges(flowEdges);
  }, [graphData, enabledCategories, trimmedQuery, setNodes, setEdges]);

  useEffect(() => {
    applyLayoutAndFilters();
  }, [applyLayoutAndFilters]);

  const runPerfectFit = useCallback(
    (duration = 250) => {
      fitView({ padding: 0.12, minZoom: 0.05, maxZoom: 1.15, duration });
      setTimeout(() => {
        setZoomPercent(Math.round((getZoom() || 1) * 100));
      }, duration + 30);
    },
    [fitView, getZoom]
  );

  useEffect(() => {
    if (nodes.length > 0) {
      const timer = setTimeout(() => {
        runPerfectFit(260);
      }, 80);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [nodes.length, selectedParam, runPerfectFit]);

  // Refit cleanly when the right-side inspector opens or closes and changes canvas width
  useEffect(() => {
    if (nodes.length === 0) return undefined;
    const timer = setTimeout(() => {
      runPerfectFit(220);
    }, 100);
    return () => clearTimeout(timer);
  }, [isInspectorOpen, nodes.length, runPerfectFit]);

  const selectedRawNode = useMemo(() => {
    if (!selectedNodeId || !graphData?.nodes) return null;
    return graphData.nodes.find((n) => n.id === selectedNodeId) || null;
  }, [selectedNodeId, graphData]);

  const handleModeChange = (value) => {
    setSearchText('');
    if (value === 'overview') {
      setSearchParams({});
    } else {
      setSearchParams({ investigation: value });
    }
  };

  const handleToggleCategory = (categoryKey) => {
    setEnabledCategories((prev) => {
      const next = new Set(prev);
      if (next.has(categoryKey)) {
        next.delete(categoryKey);
      } else {
        next.add(categoryKey);
      }
      return next;
    });
  };

  const handleFocusSearchMatch = (event) => {
    event.preventDefault();
    if (!trimmedQuery) return;
    const matched = nodes.find((n) => n.data?.isSearchMatch);
    if (matched) {
      setSelectedNodeId(matched.id);
      setCenter(matched.position.x + 112, matched.position.y + 38, {
        zoom: 1.15,
        duration: 350,
      });
    }
  };

  const handleResetGraph = () => {
    setSearchText('');
    setSelectedNodeId(null);
    setEnabledCategories(new Set(FILTER_CATEGORIES.map((c) => c.key)));
    applyLayoutAndFilters();
    setTimeout(() => runPerfectFit(260), 70);
  };

  const stats = graphData?.stats || {};
  const isSingleNoEntities =
    graphData?.mode === 'investigation' && (stats.entityCount ?? 0) === 0;
  const isOverviewEmpty =
    graphData?.mode === 'overview' && (stats.nodeCount ?? 0) === 0;
  const hasNoMatchesNote =
    graphData?.mode === 'investigation' &&
    (stats.entityCount ?? 0) > 0 &&
    (stats.historicalMatchCount ?? 0) === 0 &&
    (stats.relatedInvestigationCount ?? 0) === 0;

  return (
    <div className="space-y-5 animate-slide-up">
      <SectionHeader
        title="Threat Graph"
        description="Dynamic IOC correlation across saved investigations, extracted entities, and historical incidents."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={selectedParam}
              onChange={(e) => handleModeChange(e.target.value)}
              aria-label="Select graph scope"
              className="h-9 max-w-[280px] rounded-lg border border-border-default bg-navy-950 px-3 text-xs text-slate-100 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30"
            >
              <option value="overview">Overview (Latest 25 Investigations)</option>
              {investigationsList.map((inv) => (
                <option key={inv.investigationId} value={inv.investigationId}>
                  {inv.investigationId} · {inv.threatSeverity} ({inv.threatScore})
                </option>
              ))}
              {selectedParam !== 'overview' &&
                !investigationsList.some((i) => i.investigationId === selectedParam) && (
                  <option value={selectedParam}>{selectedParam}</option>
                )}
            </select>

            <div className="flex items-center rounded-lg border border-border-default bg-navy-950 p-0.5">
              <button
                type="button"
                onClick={() =>
                  zoomOut({ duration: 180 }).then(() =>
                    setZoomPercent(Math.round((getZoom() || 1) * 100))
                  )
                }
                disabled={nodes.length === 0}
                aria-label="Zoom out"
                title="Zoom out"
                className="rounded-md p-1.5 text-slate-300 hover:bg-navy-800 hover:text-white disabled:opacity-40"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <span className="min-w-[44px] px-1.5 text-center font-mono text-[11px] text-slate-300 tabular-nums">
                {zoomPercent}%
              </span>
              <button
                type="button"
                onClick={() =>
                  zoomIn({ duration: 180 }).then(() =>
                    setZoomPercent(Math.round((getZoom() || 1) * 100))
                  )
                }
                disabled={nodes.length === 0}
                aria-label="Zoom in"
                title="Zoom in"
                className="rounded-md p-1.5 text-slate-300 hover:bg-navy-800 hover:text-white disabled:opacity-40"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
            </div>

            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => runPerfectFit(250)}
              disabled={nodes.length === 0}
            >
              <Maximize2 className="h-3.5 w-3.5" />
              <span>Fit View</span>
            </Button>

            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => setTrackpadPanMode((prev) => !prev)}
              title={
                trackpadPanMode
                  ? 'Trackpad mode: two-finger swipe pans, pinch or Ctrl+scroll zooms'
                  : 'Mouse mode: scroll wheel zooms, drag canvas to pan'
              }
            >
              {trackpadPanMode ? (
                <>
                  <Hand className="h-3.5 w-3.5 text-accent-blue-glow" />
                  <span>Scroll: Pan</span>
                </>
              ) : (
                <>
                  <Mouse className="h-3.5 w-3.5 text-accent-violet-glow" />
                  <span>Scroll: Zoom</span>
                </>
              )}
            </Button>

            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={handleResetGraph}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset</span>
            </Button>
          </div>
        }
      />

      {/* Search & Category Toggles */}
      <Card>
        <CardContent className="space-y-3 py-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <form onSubmit={handleFocusSearchMatch} className="flex flex-1 gap-2 max-w-md">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={searchText}
                  onChange={(e) => setSearchText(e.target.value)}
                  placeholder="Highlight node by entity, ID, or incident..."
                  aria-label="Search graph entities"
                  className="h-9 w-full rounded-lg border border-border-default bg-navy-950 pl-8 pr-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-accent-blue focus:outline-none focus:ring-2 focus:ring-accent-blue/30"
                />
                {searchText && (
                  <button
                    type="button"
                    onClick={() => setSearchText('')}
                    aria-label="Clear node search"
                    className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:text-white"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
              <Button type="submit" variant="secondary" size="sm" disabled={!trimmedQuery}>
                Focus
              </Button>
            </form>

            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              {graphData && (
                <span className="font-mono tabular-nums">
                  {nodes.length} nodes · {edges.length} edges
                </span>
              )}
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setShowLegend((prev) => !prev)}
              >
                {showLegend ? 'Hide Legend' : 'Show Legend'}
              </Button>
            </div>
          </div>

          {/* Category Toggles */}
          <div className="flex flex-wrap items-center gap-2">
            {FILTER_CATEGORIES.map((cat) => {
              const active = enabledCategories.has(cat.key);
              return (
                <button
                  key={cat.key}
                  type="button"
                  onClick={() => handleToggleCategory(cat.key)}
                  aria-pressed={active}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors',
                    active
                      ? 'border-border-default bg-navy-950/90 text-slate-100'
                      : 'border-border-subtle bg-navy-950/30 text-slate-500 opacity-60'
                  )}
                >
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: cat.color }}
                  />
                  <span>{cat.label}</span>
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {isLoading && (
        <Card className="h-[540px] p-6">
          <div className="flex h-full flex-col items-center justify-center gap-3 text-center">
            <Network className="h-8 w-8 animate-pulse text-accent-blue-glow" />
            <p className="text-sm text-slate-300">Building Threat Correlation Graph...</p>
          </div>
        </Card>
      )}

      {!isLoading && error && (
        <Card className="border-risk-high/40 bg-risk-high/10">
          <CardContent className="flex flex-col gap-4 py-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-risk-high-soft" />
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Unable to Load Threat Graph
                </h2>
                <p className="mt-1 text-xs text-risk-high-soft">{error}</p>
              </div>
            </div>
            <Button type="button" variant="secondary" size="sm" onClick={loadGraph}>
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Retry</span>
            </Button>
          </CardContent>
        </Card>
      )}

      {!isLoading && !error && (isSingleNoEntities || isOverviewEmpty) && (
        <Card className="border-dashed">
          <CardContent className="flex flex-col items-center justify-center py-16 text-center">
            <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-accent-blue/25 bg-accent-blue/10 text-accent-blue-glow">
              <Share2 className="h-6 w-6" />
            </div>
            <h2 className="text-base font-semibold text-white">
              {isSingleNoEntities
                ? 'No Extracted Entities for This Investigation'
                : 'No Investigations to Graph Yet'}
            </h2>
            <p className="mt-1.5 max-w-md text-sm text-slate-400">
              {isSingleNoEntities
                ? `Investigation ${graphData.investigationId} did not contain extractable IOCs (phone numbers, URLs, domains, emails, payment handles, or organizations) to map.`
                : 'Analyze suspicious messages first to populate the threat correlation graph.'}
            </p>
            <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
              {isSingleNoEntities && (
                <Link to={`/investigations/${encodeURIComponent(graphData.investigationId)}`}>
                  <Button variant="secondary" size="sm">
                    Back to Investigation
                  </Button>
                </Link>
              )}
              <Link to="/analyze">
                <Button variant="primary" size="sm">
                  <ScanSearch className="h-3.5 w-3.5" />
                  <span>Start Investigation</span>
                </Button>
              </Link>
            </div>
          </CardContent>
        </Card>
      )}

      {!isLoading && !error && !isSingleNoEntities && !isOverviewEmpty && (
        <>
          {hasNoMatchesNote && (
            <div className="flex items-center gap-2 rounded-xl border border-border-subtle bg-navy-900/75 px-4 py-2.5 text-xs text-slate-400">
              <Info className="h-4 w-4 shrink-0 text-accent-blue-glow" />
              <span>
                No historical incident matches or cross-investigation entity overlaps were found for this case. Showing extracted entities only.
              </span>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <Card
              className={cn(
                'overflow-hidden',
                selectedRawNode ? 'lg:col-span-8' : 'lg:col-span-12'
              )}
            >
              <div className="h-[580px] w-full bg-navy-950/90">
                <ReactFlow
                  nodes={nodes}
                  edges={edges}
                  nodeTypes={NODE_TYPES}
                  onNodesChange={onNodesChange}
                  onEdgesChange={onEdgesChange}
                  onNodeClick={(_event, node) => setSelectedNodeId(node.id)}
                  onPaneClick={() => setSelectedNodeId(null)}
                  onMoveEnd={(_event, viewport) => {
                    if (viewport?.zoom) {
                      setZoomPercent(Math.round(viewport.zoom * 100));
                    }
                  }}
                  fitView
                  fitViewOptions={{ padding: 0.12, minZoom: 0.05, maxZoom: 1.15 }}
                  minZoom={0.05}
                  maxZoom={2.5}
                  panOnScroll={trackpadPanMode}
                  panOnScrollSpeed={0.9}
                  zoomOnScroll={!trackpadPanMode}
                  zoomOnPinch
                  panOnDrag
                  zoomOnDoubleClick={false}
                  proOptions={{ hideAttribution: true }}
                >
                  <Background color="#1e293b" gap={24} />
                  <Controls className="!border !border-border-subtle !bg-navy-900 !text-slate-200" />
                  <MiniMap
                    pannable
                    zoomable
                    nodeColor={(n) => getNodeTypeConfig(n.data?.nodeType).color}
                    maskColor="rgba(5, 8, 20, 0.75)"
                    className="!border !border-border-subtle !bg-navy-900"
                  />
                </ReactFlow>
              </div>
            </Card>

            {selectedRawNode && (
              <div className="lg:col-span-4">
                <GraphNodeInspector
                  node={selectedRawNode}
                  onClose={() => setSelectedNodeId(null)}
                  onSelectInvestigation={(invId) => handleModeChange(invId)}
                />
              </div>
            )}
          </div>

          {showLegend && (
            <Card>
              <CardContent className="flex flex-wrap items-center gap-x-5 gap-y-2 py-3 text-[11px] text-slate-300">
                <span className="font-mono uppercase tracking-wider text-slate-500">
                  Legend:
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-4 rounded-sm border border-accent-blue bg-accent-blue/25" />
                  Current Investigation
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-4 rounded-sm border border-dashed border-risk-medium bg-risk-medium/20" />
                  Historical Incident (Demo)
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-4 rounded-sm border border-dashed border-accent-cyan bg-accent-cyan/20" />
                  Related Investigation
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-0.5 w-5 bg-accent-violet-glow" />
                  Highlighted Shared Entity Edge
                </span>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}

export function ThreatGraphPage() {
  return (
    <ReactFlowProvider>
      <ThreatGraphCanvas />
    </ReactFlowProvider>
  );
}
