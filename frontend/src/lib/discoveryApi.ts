import { api } from './api'

export interface DiscoveryLocal {
  default_cidr: string
  syslog_host: string | null
  ports: { udp: number; tcp: number; tls: number }
  hint: string
}

export interface DiscoveredHost {
  ip: string
  hostname: string | null
  open_ports: number[]
  services: Record<string, string>
  device_type: string
  source_type: string
  collection_method: string
  collector_port: number | null
  collector_protocol: string
  collector_type: string
  notes: string[]
}

export interface DiscoveryScanResult {
  cidr: string
  scanned_hosts: number
  discovered: number
  open_ports_total: number
  duration_ms: number
  truncated: boolean
  platform_syslog: {
    host: string | null
    udp_port: number
    tcp_port: number
    tls_port: number
    instruction: string
  }
  hosts: DiscoveredHost[]
}

export interface DiscoveryScanRequest {
  cidr?: string
  ports?: number[]
  timeout_sec?: number
  concurrency?: number
  include_icmp?: boolean
  resolve_names?: boolean
  max_hosts?: number
  max_duration_sec?: number
  syslog_ip?: string
}

export const discoveryApi = {
  local(): Promise<DiscoveryLocal> {
    return api.get<DiscoveryLocal>('/discovery/local')
  },

  scan(payload: DiscoveryScanRequest): Promise<DiscoveryScanResult> {
    return api.post<DiscoveryScanResult>('/discovery/scan', payload)
  },
}
