import { useState } from 'react'
import type { RelayHop, RelayHopGeo } from '../../types/forensics'

interface GeoTraceMapProps {
    originGeo: RelayHopGeo | null
    relayHops: RelayHop[]
}

function project(lat: number, lon: number, width = 800, height = 380): [number, number] {
    const x = ((lon + 180) / 360) * width
    const y = ((90 - lat) / 180) * height
    return [x, y]
}

// Simplified stylized continent polygons in equirectangular (lon, lat) coordinates
const CONTINENT_POLYS: Array<Array<[number, number]>> = [
    // North America
    [[-168, 65], [-140, 70], [-95, 72], [-55, 52], [-75, 35], [-82, 24], [-97, 18], [-105, 20], [-125, 48]],
    // South America
    [[-80, 10], [-60, 10], [-35, -6], [-42, -23], [-62, -40], [-68, -54], [-75, -45], [-81, -5]],
    // Europe
    [[-10, 36], [0, 44], [-5, 58], [15, 68], [40, 66], [42, 46], [28, 40], [12, 38]],
    // Africa
    [[-17, 15], [-6, 35], [32, 31], [50, 11], [40, -12], [28, -33], [16, -34], [12, -12], [5, 4]],
    // Asia
    [[40, 66], [100, 74], [170, 66], [142, 50], [128, 35], [108, 16], [102, 2], [78, 8], [66, 24], [46, 30], [36, 42]],
    // Australia
    [[114, -22], [132, -12], [153, -25], [148, -38], [130, -33], [115, -34]],
]

export default function GeoTraceMap({ originGeo, relayHops }: GeoTraceMapProps) {
    const geoPoints = relayHops
        .filter((h) => h.geo !== null)
        .map((h) => ({
            hop: h.hop,
            geo: h.geo!,
            protocol: h.protocol,
            tls: h.tls,
        }))

    if (geoPoints.length === 0 && originGeo) {
        geoPoints.push({ hop: 1, geo: originGeo, protocol: 'SMTP', tls: false })
    }

    const [selectedIdx, setSelectedIdx] = useState<number>(0)
    const selected = geoPoints[selectedIdx] || null

    return (
        <div className="geo-map-container">
            <svg viewBox="0 0 800 380" className="geo-map-svg" role="img" aria-label="Origin Geolocation Trace Map">
                <defs>
                    <radialGradient id="originPulse" cx="50%" cy="50%" r="50%">
                        <stop offset="0%" stopColor="#ef4444" stopOpacity="0.8" />
                        <stop offset="100%" stopColor="#ef4444" stopOpacity="0" />
                    </radialGradient>
                </defs>

                {/* Coordinate Grid */}
                {[-120, -60, 0, 60, 120].map((lon) => {
                    const [x] = project(0, lon)
                    return <line key={`lon-${lon}`} x1={x} y1={0} x2={x} y2={380} stroke="rgba(255,255,255,0.06)" strokeDasharray="3 3" />
                })}
                {[-60, -30, 0, 30, 60].map((lat) => {
                    const [, y] = project(lat, 0)
                    return <line key={`lat-${lat}`} x1={0} y1={y} x2={800} y2={y} stroke="rgba(255,255,255,0.06)" strokeDasharray="3 3" />
                })}

                {/* Continents */}
                {CONTINENT_POLYS.map((poly, idx) => {
                    const pts = poly.map(([lon, lat]) => project(lat, lon).join(',')).join(' ')
                    return (
                        <polygon
                            key={idx}
                            points={pts}
                            fill="rgba(99, 102, 241, 0.14)"
                            stroke="rgba(139, 92, 246, 0.35)"
                            strokeWidth="1"
                        />
                    )
                })}

                {/* Relay Arcs */}
                {geoPoints.map((pt, i) => {
                    if (i === 0) return null
                    const [x1, y1] = project(geoPoints[i - 1].geo.lat, geoPoints[i - 1].geo.lon)
                    const [x2, y2] = project(pt.geo.lat, pt.geo.lon)
                    const mx = (x1 + x2) / 2
                    const my = Math.min(y1, y2) - 28
                    return (
                        <path
                            key={`arc-${i}`}
                            d={`M ${x1} ${y1} Q ${mx} ${my} ${x2} ${y2}`}
                            fill="none"
                            stroke="#f59e0b"
                            strokeWidth="2"
                            strokeDasharray="5 4"
                        />
                    )
                })}

                {/* Hop Markers */}
                {geoPoints.map((pt, i) => {
                    const [cx, cy] = project(pt.geo.lat, pt.geo.lon)
                    const isOrigin = i === 0
                    const color = isOrigin ? '#ef4444' : '#38bdf8'
                    return (
                        <g key={`pin-${i}`} style={{ cursor: 'pointer' }} onClick={() => setSelectedIdx(i)}>
                            {isOrigin && <circle cx={cx} cy={cy} r={18} fill="url(#originPulse)" />}
                            <circle cx={cx} cy={cy} r={isOrigin ? 7 : 5} fill={color} stroke="#fff" strokeWidth="1.5" />
                            <text x={cx + 10} y={cy + 4} fontSize="11" fill="#e2e8f0" fontWeight="600">
                                H{pt.hop}: {pt.geo.city}, {pt.geo.country_code}
                            </text>
                        </g>
                    )
                })}
            </svg>

            {selected ? (
                <div className="geo-selected-bar">
                    <div>
                        <strong>Hop #{selected.hop}</strong> &bull; <code>{selected.geo.ip}</code> &bull;{' '}
                        {selected.geo.city}, {selected.geo.region}, {selected.geo.country} ({selected.geo.lat.toFixed(2)}, {selected.geo.lon.toFixed(2)})
                    </div>
                    <div className="geo-badges">
                        <span className="mini-tag">{selected.geo.asn}</span>
                        <span className="mini-tag">{selected.geo.isp}</span>
                        {selected.geo.is_tor && <span className="mini-tag danger">TOR EXIT</span>}
                        {selected.geo.is_vpn && <span className="mini-tag warn">VPN</span>}
                        {selected.geo.is_proxy && <span className="mini-tag warn">PROXY</span>}
                        {selected.geo.is_cloud && <span className="mini-tag info">CLOUD</span>}
                    </div>
                </div>
            ) : (
                <div className="geo-selected-bar">No public originating IP found in headers.</div>
            )}
        </div>
    )
}

