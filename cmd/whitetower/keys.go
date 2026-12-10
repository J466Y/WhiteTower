package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/config"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/logging"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// The keys commands run where the server runs, with its configuration and
// the runtime role's credentials (kubectl exec, docker compose exec): access
// to the deployment is what lets someone withdraw a key, and no API does
// (plan P1-05, decision 6).
func newKeysCommand(load func() (config.Config, error)) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "List and withdraw the keys that sign access tokens (plan P1-05)",
	}
	cmd.AddCommand(newKeysListCommand(load), newKeysWithdrawCommand(load))
	return cmd
}

func newKeysListCommand(load func() (config.Config, error)) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List every token key, oldest first, with the file of this host's key directory that holds it",
		Long: "List every token key, oldest first: its ID, the kid of the tokens it signs, its status, its times " +
			"and the file of machine_identity.token_key_dir on this host that holds its private half. " +
			"It changes nothing, and records no event.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, database, err := openForKeys(load)
			if err != nil {
				return err
			}
			defer database.Close()
			list, err := agentid.NewTokenKeys(agentid.TokenKeysOptions{DB: database}).List(cmd.Context())
			if err != nil {
				return err
			}
			held := heldKeys(cfg, cmd.ErrOrStderr())
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "KEY ID\tSTATUS\tCREATED\tACTIVATED\tRETIRED\tWITHDRAWN\tREASON\tFILE")
			for _, k := range list {
				file, reason := "-", "-"
				if h, ok := held[k.KeyID]; ok {
					file = h.File
				}
				if k.WithdrawalReason != "" {
					reason = k.WithdrawalReason
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.KeyID, k.Status, k.CreatedAt.UTC().Format(time.RFC3339),
					stamp(k.ActivatedAt), stamp(k.RetiredAt), stamp(k.WithdrawnAt), reason, file)
			}
			return w.Flush()
		},
	}
}

func newKeysWithdrawCommand(load func() (config.Config, error)) *cobra.Command {
	var w agentid.Withdrawal
	cmd := &cobra.Command{
		Use:   "withdraw <key-id>",
		Short: "Take a token key out of service, and out of the JWKS of every replica, for good",
		Long: "Take a token key out of service, and out of the JWKS of every replica, for good, and record it in " +
			"the audit log with the reason and this host's name. Every replica stops publishing it within 10 " +
			"seconds, and verifiers drop it within 5 minutes. Withdrawing the active key takes a choice: " +
			"--promote names a next key to make active in its place, whose file this host's key directory " +
			"holds; with no key next, --no-replacement accepts that no replica signs access tokens until a " +
			"new key is added to the key directory. Keys of one directory may leak together: no other key " +
			"replaces the active one unless named. A key ID may start with a dash: give the key after --, " +
			"and the key to promote as --promote=<key-id>, as in: whitetower keys withdraw --reason compromised " +
			"--promote=<key-id> -- <key-id>.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, database, err := openForKeys(load)
			if err != nil {
				return err
			}
			defer database.Close()
			eventCatalog, err := audit.LoadCatalog(events.Files)
			if err != nil {
				return err
			}
			logger := logging.New(cmd.ErrOrStderr(), cfg.Log.Level)
			tokens := agentid.NewTokenKeys(agentid.TokenKeysOptions{
				DB: database, Clock: clock.System, Writer: audit.NewWriter(eventCatalog, clock.System),
				Bus: notify.NewPostgres(notify.PostgresOptions{DB: database, Logger: logger}), Logger: logger,
			})
			w.KeyID = args[0]
			if w.Host, err = os.Hostname(); err != nil || w.Host == "" {
				w.Host = "unknown"
			}
			if w.Promote != "" {
				w.Held = heldKeys(cfg, cmd.ErrOrStderr())
			}
			if err := tokens.Withdraw(cmd.Context(), w); err != nil {
				var refusal *agentid.Refusal
				if errors.As(err, &refusal) {
					return fmt.Errorf("refused: %s", refusal.Detail)
				}
				return err
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Withdrew the key %s (%s).\n", w.KeyID, w.Reason)
			switch {
			case w.Promote != "":
				_, _ = fmt.Fprintf(out, "The key %s is active in its place.\n", w.Promote)
			case w.NoReplacement:
				_, _ = fmt.Fprintln(out, "No key is active: no replica signs access tokens until a new key is added to the key directory.")
			}
			_, _ = fmt.Fprintln(out, "Every replica stops publishing it within 10 seconds, and verifiers drop it within 5 minutes.")
			return nil
		},
	}
	cmd.Flags().StringVar(&w.Reason, "reason", "", "why: compromised, suspected_compromise or published_in_error (required)")
	cmd.Flags().StringVar(&w.Promote, "promote", "", "the next key to make active in place of the active key withdrawn")
	cmd.Flags().BoolVar(&w.NoReplacement, "no-replacement", false,
		"withdraw the active key with no key to replace it, when no key is next")
	_ = cmd.MarkFlagRequired("reason")
	return cmd
}

// openForKeys loads the configuration, and opens the database as the
// runtime role, as the server does.
func openForKeys(load func() (config.Config, error)) (config.Config, *db.DB, error) {
	cfg, err := load()
	if err != nil {
		return cfg, nil, err
	}
	if cfg.Database.URL == "" {
		return cfg, nil, errors.New("database.url: required")
	}
	database, err := db.Open(cfg.Database)
	return cfg, database, err
}

// heldKeys reads this host's key directory, and says on stderr what it
// skipped, which never repeats what a file holds.
func heldKeys(cfg config.Config, stderr io.Writer) map[string]keys.DirKey {
	if cfg.MachineIdentity.TokenKeyDir == "" {
		_, _ = fmt.Fprintln(stderr, "whitetower: machine_identity.token_key_dir is not set: no key file is read")
		return nil
	}
	held, problems, err := keys.ReadDir(cfg.MachineIdentity.TokenKeyDir)
	if err != nil {
		problems = append(problems, err)
	}
	for _, p := range problems {
		_, _ = fmt.Fprintln(stderr, "whitetower:", p)
	}
	return held
}

// stamp writes a time that may be missing.
func stamp(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}
