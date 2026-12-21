package main

import (
	"encoding/json"
	"io"
	"sort"
	"time"
)

// Machine-readable output for the OpenWrt front end. The terminal tables in
// report.go are for humans; the LuCI page needs stable field names instead of
// fixed-width columns it would have to parse with a regex.

type jsonEndpoint struct {
	Endpoint  string `json:"endpoint"`
	IP        string `json:"ip"`
	Node      string `json:"node"`
	Country   string `json:"country"`
	City      string `json:"city"`
	PingMs    int64  `json:"ping_ms"`
	TunPingMs int64  `json:"tun_ping_ms"`
	LossPct   int    `json:"loss_pct"`
	// Download throughput measured inside the tunnel, in Mbit/s. Only filled
	// when the run asked for -speed; 0 means "not measured" rather than "zero
	// throughput", which is why speed_measured carries the distinction.
	SpeedMbps     float64 `json:"speed_mbps"`
	SpeedMeasured bool    `json:"speed_measured"`
	Torn          bool    `json:"torn"`
	TGSeen        bool    `json:"tg_seen"`
	TGOK          bool    `json:"tg_ok"`
	TGRTTMs       int64   `json:"tg_rtt_ms"`
	TGDCs         int     `json:"tg_dcs"`
	TGTotal       int     `json:"tg_total"`
	Measured      bool    `json:"measured"`
	// MASQUE fork: -youtube and -site. Absent when the check did not run.
	YouTube *jsonYouTube `json:"youtube,omitempty"`
	Sites   []jsonSite   `json:"sites,omitempty"`
}

type jsonSite struct {
	Host  string `json:"host"`
	OK    bool   `json:"ok"`
	Code  int    `json:"code"`
	RTTMs int64  `json:"rtt_ms"`
	Fail  string `json:"fail,omitempty"`
}

type jsonYouTube struct {
	OK    bool       `json:"ok"`
	RTTMs int64      `json:"rtt_ms"` // the slower of the two
	Hosts []jsonSite `json:"hosts"`
}

func jsonSites(rs []siteResult) []jsonSite {
	var out []jsonSite
	for _, r := range rs {
		out = append(out, jsonSite{r.host, r.ok(), r.code, ms(r.rtt), r.fail})
	}
	return out
}

func jsonYouTubeOf(rs []siteResult) *jsonYouTube {
	if len(rs) == 0 {
		return nil
	}
	y := &jsonYouTube{OK: allSitesOK(rs), Hosts: jsonSites(rs)}
	for _, r := range rs {
		y.RTTMs = max(y.RTTMs, ms(r.rtt))
	}
	return y
}

type jsonReport struct {
	// Proto is the protocol the scan ran (wg, awg, masque, masque-h2): the page
	// builds a different config for a MASQUE endpoint and offers the interface.
	Proto     string         `json:"proto,omitempty"`
	Working   int            `json:"working"`
	Probed    int            `json:"probed"`
	TGOK      int            `json:"tg_working"`
	TGTotal   int            `json:"tg_total"`
	Error     string         `json:"error,omitempty"`
	Endpoints []jsonEndpoint `json:"endpoints"`
}

func jsonFromPhase(ph phaseResult) jsonReport {
	rep := jsonReport{
		Proto:     ph.run.name,
		Probed:    len(ph.results),
		Endpoints: make([]jsonEndpoint, 0, len(ph.results)),
	}
	if len(telegramDCs) > 0 {
		rep.TGTotal = len(telegramDCs)
	}
	// MASQUE fork: best first. The page marks the first row as the best one and
	// takes the interface's endpoints from the top; the results themselves come
	// in the order the addresses were probed.
	sorted := append([]endpointResult(nil), ph.results...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].durable != sorted[j].durable {
			return sorted[i].durable
		}
		return lessByLossRTT(sorted[i], sorted[j])
	})
	for _, r := range sorted {
		if !r.ok {
			continue
		}
		rep.Working++
		e := jsonEndpoint{
			Endpoint:  r.endpoint,
			IP:        r.ip.String(),
			Node:      r.exit.colo,
			Country:   r.exit.loc,
			City:      r.exit.coloCity,
			PingMs:    ms(r.epPing),
			TunPingMs: ms(r.tunPing),
			LossPct:   int(r.loss*100 + 0.5),
			// speed is only set by the -speed phase; leave it unmeasured
			// otherwise so the UI can tell "0 Mbit" from "not tested".
			SpeedMbps:     r.speed,
			SpeedMeasured: r.speed > 0,
			Torn:          !r.durable,
			TGSeen:        r.tgSeen,
			TGOK:          r.tgOK,
			TGRTTMs:       ms(r.tg),
			TGDCs:         popcount8(r.tgDCs),
			TGTotal:       len(telegramDCs),
			Measured:      r.measured,
			YouTube:       jsonYouTubeOf(r.youtube),
			Sites:         jsonSites(r.sites),
		}
		if e.TGOK {
			rep.TGOK++
		}
		rep.Endpoints = append(rep.Endpoints, e)
	}
	return rep
}

// ms renders a duration as whole milliseconds; an unmeasured value stays 0,
// which the UI reads as "not sampled" rather than "instant".
func ms(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64(d.Round(time.Millisecond) / time.Millisecond)
}

func popcount8(v uint8) int {
	n := 0
	for v != 0 {
		n += int(v & 1)
		v >>= 1
	}
	return n
}

func writeJSON(w io.Writer, rep jsonReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

func writeJSONError(w io.Writer, msg string) error {
	return writeJSON(w, jsonReport{Error: msg, Endpoints: []jsonEndpoint{}})
}
