import { useMemo, useState } from 'react'
import type { AttributionGraphData } from '../../types/forensics'

interface AttributionGraphProps {
    data: AttributionGraphData
}

const TYPE_COLORS: Record<string, string> = {
    campaign: '#ef4444',
    sender: '#6366f1',
    domain: '#8b5cf6',
    ip: '#f59e0b',
    asn: '#14b8a6',
    reply_to: '#ec4899',
    url_domain: '#f97316',
}

export default function AttributionGraph({ data }: AttributionGraphProps) {
    const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
    const [typeFilter, setTypeFilter] = useState<string>('all')

    const visibleNodes = useMemo(() => {
        if (typeFilter === 'all') return data.nodes.slice(0, 48)
        return data.nodes.filter((n) => n.type === typeFilter).slice(0, 48)
    }, [data.nodes, typeFilter])

    const positioned = useMemo(() => {
        const w = 780
        const h = 420
        const cx = w / 2
        const cy = h / 2
        const map = new Map<string, { x: number; y: number }>()

        // Arrange nodes in concentric semantic rings for readable deterministic layout
        const groups: Record<string, typeof visibleNodes> = {}
        for (const n of visibleNodes) {
            groups[n.type] = groups[n.type] || []
            groups[n.type].push(n)
        }
        const rings = ['campaign', 'ip', 'sender', 'domain', 'reply_to', 'url_domain', 'asn']
        rings.forEach((ringType, rIdx) => {
            const list = groups[ringType] || []
            const radius = ringType === 'campaign' ? 50 : 95 + rIdx * 28
            list.forEach((node, idx) => {
                const angle = (2 * Math.PI * idx) / Math.max(1, list.length) + rIdx * 0.4
                map.set(node.id, {
                    x: Math.max(40, Math.min(w - 40, cx + radius * Math.cos(angle) * 1.45)),
                    y: Math.max(30, Math.min(h - 30, cy + radius * Math.sin(angle) * 0.85)),
                })
            })
        })
        return map
    }, [visibleNodes])

    const selectedNode = visibleNodes.find((n) => n.id === selectedNodeId) || null
    const connectedEdges = selectedNode
        ? data.edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
        : []

    return (
        <div className="attr-graph-wrap">
            <div className="attr-legend">
                <button
                    className={`legend-pill ${typeFilter === 'all' ? 'active' : ''}`}
                    onClick={() => setTypeFilter('all')}
                >
                    All ({data.nodes.length})
                </button>
                {Object.entries(TYPE_COLORS).map(([t, col]) => (
                    <button
                        key={t}
                        className={`legend-pill ${typeFilter === t ? 'active' : ''}`}
                        onClick={() => setTypeFilter(typeFilter === t ? 'all' : t)}
                    >
                        <span className="legend-dot" style={{ background: col }} />
                        {t}
                    </button>
                ))}
            </div>

            {visibleNodes.length === 0 ? (
                <div className="empty-state">
                    Analyze emails or submit `.eml` samples to populate the entity correlation graph.
                </div>
            ) : (
                <svg viewBox="0 0 780 420" className="attr-graph-svg">
                    {data.edges.map((e, i) => {
                        const p1 = positioned.get(e.source)
                        const p2 = positioned.get(e.target)
                        if (!p1 || !p2) return null
                        const highlighted = selectedNodeId && (e.source === selectedNodeId || e.target === selectedNodeId)
                        return (
                            <line
                                key={i}
                                x1={p1.x}
                                y1={p1.y}
                                x2={p2.x}
                                y2={p2.y}
                                stroke={highlighted ? '#a78bfa' : 'rgba(148, 163, 184, 0.25)'}
                                strokeWidth={highlighted ? 2.2 : 1}
                            />
                        )
                    })}

                    {visibleNodes.map((n) => {
                        const pos = positioned.get(n.id)
                        if (!pos) return null
                        const color = TYPE_COLORS[n.type] || '#94a3b8'
                        const isSel = n.id === selectedNodeId
                        return (
                            <g
                                key={n.id}
                                style={{ cursor: 'pointer' }}
                                onClick={() => setSelectedNodeId(isSel ? null : n.id)}
                            >
                                <circle
                                    cx={pos.x}
                                    cy={pos.y}
                                    r={n.type === 'campaign' ? 11 : 7}
                                    fill={color}
                                    stroke={isSel ? '#ffffff' : '#0f172a'}
                                    strokeWidth={isSel ? 2.5 : 1.5}
                                />
                                <text
                                    x={pos.x + 10}
                                    y={pos.y + 4}
                                    fontSize="10"
                                    fill="#e2e8f0"
                                >
                                    {n.label.length > 24 ? n.label.slice(0, 22) + '..' : n.label}
                                </text>
                            </g>
                        )
                    })}
                </svg>
            )}

            {selectedNode && (
                <div className="geo-selected-bar">
                    <div>
                        <strong>[{selectedNode.type.toUpperCase()}]</strong> {selectedNode.label} &bull; Risk:{' '}
                        {selectedNode.risk.toFixed(0)}/100
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--color-text-secondary)' }}>
                        {connectedEdges.length} correlated link(s):{' '}
                        {connectedEdges.slice(0, 4).map((e) => e.relation).join(', ')}
                    </div>
                </div>
            )}
        </div>
    )
}

