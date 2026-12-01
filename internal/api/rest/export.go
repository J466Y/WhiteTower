package rest

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/inventory"
)

// The bounds of an export of the inventory (plan P1-04, step 9), beside the
// gate of exports that the inventory keeps. They are deadlines of the
// network, on the real time that net/http needs: nothing stores or compares
// them.
const (
	// exportDeadline bounds how long an export reads the inventory.
	exportDeadline = 2 * time.Minute
	// exportWriteDeadline bounds how long the client takes to read each
	// batch, so that a client that stops reading frees its export. HTTP/2
	// closes such a connection after 30 seconds already; HTTP/1.1 has no
	// such bound of its own.
	exportWriteDeadline = 30 * time.Second
)

// exportColumns are the columns of a CSV export, in the order that the
// operation lists them.
var exportColumns = []string{
	"id", "slug", "name", "description", "kind", "source", "vendor", "framework", "deploymentLocation",
	"environments", "riskTier", "aiActClassification", "dataCategories", "useCaseId", "lifecycleState",
	"runState", "coverage", "primaryOwnerId", "primaryOwnerName", "delegateIds", "labels", "haltMode",
	"drillEligible", "createdAt", "activatedAt", "retiredAt",
}

// exportTime is how an export writes a time: RFC 3339 in UTC, with
// milliseconds (NFR-19).
const exportTime = "2006-01-02T15:04:05.000Z07:00"

// ExportAgents streams the agents that match the filters as CSV or JSON
// (P1-04, step 9). Everything that can refuse the export happens before the
// response starts: the checks, the gate and the first batch. A failure once
// it has started cuts the response off (agentStream).
func (s Server) ExportAgents(ctx context.Context, request gen.ExportAgentsRequestObject) (gen.ExportAgentsResponseObject, error) {
	p, err := s.inventoryCaller(ctx)
	if err != nil {
		return nil, err
	}
	params := request.Params
	format := gen.ExportAgentsParamsFormat("csv")
	if params.Format != nil {
		format = *params.Format
	}
	pseudonymize := params.Pseudonymize != nil && *params.Pseudonymize
	filter := agentFilterOf(params.State, params.OwnerId, params.RiskTier, params.Environment, params.Coverage,
		params.Label, params.UseCaseId, params.Q)
	reading, cancel := context.WithTimeout(ctx, exportDeadline)
	export, err := s.inventory.Export(reading, *p, filter, string(format), pseudonymize)
	if err != nil {
		cancel()
		return nil, s.listError(ctx, "exportAgents", err)
	}
	first, err := export.Next(reading)
	if err != nil {
		export.Close()
		cancel()
		return nil, s.listError(ctx, "exportAgents", err)
	}
	return agentStream{
		ctx: reading, cancel: cancel, export: export, first: first,
		json: format == "json", pseudonymize: pseudonymize, logger: s.logger,
	}, nil
}

// agentStream is the response of an export: the agents of its first batch,
// and the export that reads the next ones. The generated response would hold
// every agent in memory at once; this one holds a batch.
type agentStream struct {
	// ctx bounds the export's reads, and cancel ends it.
	ctx          context.Context
	cancel       context.CancelFunc
	export       *inventory.AgentExport
	first        []inventory.Agent
	json         bool
	pseudonymize bool
	// logger records why an export was cut off, which its client cannot
	// learn.
	logger *slog.Logger
}

// VisitExportAgentsResponse writes the agents, a batch at a time, each
// flushed to the client within exportWriteDeadline. Once the response has
// started, a failure can no longer become a problem: it cuts the response
// off with http.ErrAbortHandler, which net/http turns into a connection
// closed without the end of the body (HTTP/1.1) or a reset stream (HTTP/2),
// so that no client takes a cut export for a whole one, as CSV would let it.
func (st agentStream) VisitExportAgentsResponse(w http.ResponseWriter) error {
	defer st.cancel()
	defer st.export.Close()
	rc := http.NewResponseController(w)
	out := exportWriterOf(w, st.json, st.pseudonymize)
	h := w.Header()
	h.Set("Content-Type", out.contentType())
	h.Set("Content-Disposition", `attachment; filename="`+out.fileName()+`"`)
	w.WriteHeader(http.StatusOK)
	send := func(write func() error) {
		if err := rc.SetWriteDeadline(time.Now().Add(exportWriteDeadline)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			panic(http.ErrAbortHandler)
		}
		if err := write(); err != nil {
			panic(http.ErrAbortHandler)
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			panic(http.ErrAbortHandler)
		}
	}
	send(out.begin)
	for batch := st.first; len(batch) > 0; {
		send(func() error { return out.write(batch) })
		var err error
		if batch, err = st.export.Next(st.ctx); err != nil {
			st.logger.ErrorContext(st.ctx, "an export failed midway, and was cut off", "error", err.Error())
			panic(http.ErrAbortHandler)
		}
	}
	send(out.end)
	return nil
}

// exportWriter writes the agents of an export in its format.
type exportWriter interface {
	contentType() string
	fileName() string
	// begin writes what comes before the first agent, write a batch of
	// agents, and end what comes after the last one.
	begin() error
	write(agents []inventory.Agent) error
	end() error
}

func exportWriterOf(w http.ResponseWriter, asJSON, pseudonymize bool) exportWriter {
	if asJSON {
		return &jsonExport{w: w, pseudonymize: pseudonymize}
	}
	c := csv.NewWriter(w)
	c.UseCRLF = true // RFC 4180
	return &csvExport{w: c, pseudonymize: pseudonymize}
}

// csvExport writes an export as CSV: a header row, then a row per agent with
// the columns of exportColumns, each cell neutralized.
type csvExport struct {
	w            *csv.Writer
	pseudonymize bool
}

func (*csvExport) contentType() string { return "text/csv; charset=utf-8" }

func (*csvExport) fileName() string { return "agents.csv" }

func (e *csvExport) begin() error {
	if err := e.w.Write(exportColumns); err != nil {
		return err
	}
	e.w.Flush()
	return e.w.Error()
}

func (e *csvExport) write(agents []inventory.Agent) error {
	for i := range agents {
		row := csvRow(&agents[i], e.pseudonymize)
		for j := range row {
			row[j] = neutralize(row[j])
		}
		if err := e.w.Write(row); err != nil {
			return err
		}
	}
	e.w.Flush()
	return e.w.Error()
}

func (*csvExport) end() error { return nil }

// csvRow is an agent as a row of a CSV export: lists joined with ";", labels
// as key=value pairs by key, and no display name when the export leaves
// names out.
func csvRow(a *inventory.Agent, pseudonymize bool) []string {
	ownerName := a.PrimaryOwner.DisplayName
	if pseudonymize {
		ownerName = ""
	}
	delegates := make([]string, len(a.Delegates))
	for i, d := range a.Delegates {
		delegates[i] = d.ID.String()
	}
	labels := make([]string, 0, len(a.Labels))
	for _, k := range slices.Sorted(maps.Keys(a.Labels)) {
		labels = append(labels, k+"="+a.Labels[k])
	}
	runState := string(gen.Running)
	if a.Halted {
		runState = string(gen.Halted)
	}
	return []string{
		a.ID.String(), a.Slug, a.Name, a.Description, a.Kind, a.Source, a.Vendor, a.Framework, a.DeploymentLocation,
		strings.Join(a.Environments, ";"), a.RiskTier, a.AIActClassification, strings.Join(a.DataCategories, ";"),
		a.UseCaseID.String(), a.LifecycleState, runState, a.Coverage, a.PrimaryOwner.ID.String(), ownerName,
		strings.Join(delegates, ";"), strings.Join(labels, ";"), a.HaltMode, strconv.FormatBool(a.DrillEligible),
		a.CreatedAt.UTC().Format(exportTime), optionalTime(a.ActivatedAt), optionalTime(a.RetiredAt),
	}
}

// optionalTime writes a time that may be absent.
func optionalTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(exportTime)
}

// formulaStarts are the characters with which a spreadsheet starts a formula,
// or which it drops before reading one (threat model, T-09).
const formulaStarts = "=+-@\t\r"

// neutralize keeps a spreadsheet from running a cell as a formula (threat
// model, T-09; ST-24). A cell, or a part of one that follows a ";", which a
// spreadsheet whose list separator is ";" reads as a cell of its own, gets a
// leading "'" when it starts with one of formulaStarts, after any spaces,
// which some spreadsheets drop.
func neutralize(cell string) string {
	var b strings.Builder
	start := true
	for i := 0; i < len(cell); i++ {
		if start {
			rest := strings.TrimLeft(cell[i:], " ")
			if rest != "" && strings.IndexByte(formulaStarts, rest[0]) >= 0 {
				b.WriteByte('\'')
			}
		}
		b.WriteByte(cell[i])
		start = cell[i] == ';'
	}
	return b.String()
}

// jsonExport writes an export as a JSON array of agents, as getAgent shows
// each one, without display names when the export leaves names out.
type jsonExport struct {
	w            http.ResponseWriter
	pseudonymize bool
	written      bool
}

func (*jsonExport) contentType() string { return "application/json" }

func (*jsonExport) fileName() string { return "agents.json" }

func (e *jsonExport) begin() error {
	_, err := e.w.Write([]byte("["))
	return err
}

func (e *jsonExport) write(agents []inventory.Agent) error {
	for i := range agents {
		a := agentOf(&agents[i])
		if e.pseudonymize {
			a = pseudonymous(a)
		}
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		if e.written {
			b = append([]byte(","), b...)
		}
		if _, err := e.w.Write(b); err != nil {
			return err
		}
		e.written = true
	}
	return nil
}

func (e *jsonExport) end() error {
	_, err := e.w.Write([]byte("]\n"))
	return err
}

// pseudonymous leaves the display name out of every principal that the agent
// names, and keeps their pseudonymous IDs (NFR-20).
func pseudonymous(a gen.Agent) gen.Agent {
	a.PrimaryOwner.DisplayName = nil
	a.CreatedBy.DisplayName = nil
	for i := range a.Delegates {
		a.Delegates[i].DisplayName = nil
	}
	if t := a.PendingOwnershipTransfer; t != nil {
		t.From.DisplayName, t.To.DisplayName, t.RequestedBy.DisplayName = nil, nil, nil
	}
	return a
}
