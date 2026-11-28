package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

type WorkerConfig struct {
	GatewayAddr       string            `mapstructure:"gateway_addr"`
	NodeCode          string            `mapstructure:"node_code"`
	NodeName          string            `mapstructure:"node_name"`
	Zone              string            `mapstructure:"zone"`
	CACert            string            `mapstructure:"ca_cert"`
	CertFile          string            `mapstructure:"cert_file"`
	KeyFile           string            `mapstructure:"key_file"`
	WorkDir           string            `mapstructure:"work_dir"`
	DNSResolvers      string            `mapstructure:"dns_resolvers"`
	NucleiTemplateDir string            `mapstructure:"nuclei_template_dir"`
	NucleiPublicKey   string            `mapstructure:"nuclei_public_key"`
	MaxConcurrency    int               `mapstructure:"max_concurrency"`
	Engines           map[string]string `mapstructure:"engines"`
}

func LoadWorker() (*WorkerConfig, error) {
	v := viper.New()
	v.SetConfigFile("configs/worker.yaml")
	v.SetEnvPrefix("QK_WORKER")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	v.SetDefault("gateway_addr", "127.0.0.1:9443")
	v.SetDefault("node_code", "worker-local")
	v.SetDefault("node_name", "Local Worker")
	v.SetDefault("zone", "default")
	v.SetDefault("ca_cert", "data/certs/ca.crt")
	v.SetDefault("cert_file", "data/certs/worker.crt")
	v.SetDefault("key_file", "data/certs/worker.key")
	v.SetDefault("work_dir", "/tmp/qk-worker")
	v.SetDefault("dns_resolvers", "")
	v.SetDefault("max_concurrency", 2)
	v.SetDefault("engines.naabu", "/usr/local/bin/naabu")
	v.SetDefault("engines.nmap", "/usr/bin/nmap")
	v.SetDefault("engines.subfinder", "/usr/local/bin/subfinder")
	v.SetDefault("engines.dnsx", "/usr/local/bin/dnsx")
	v.SetDefault("engines.httpx", "/usr/local/bin/httpx")
	v.SetDefault("engines.tlsx", "/usr/local/bin/tlsx")
	v.SetDefault("engines.nuclei", "/usr/local/bin/nuclei")
	v.SetDefault("nuclei_template_dir", "/opt/qk/templates/approved")
	v.SetDefault("nuclei_public_key", "/opt/qk/public-key.pem")
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok && !strings.Contains(err.Error(), "no such file") {
			return nil, err
		}
	}
	var cfg WorkerConfig
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, err
	}
	if cfg.NodeCode == "" || cfg.GatewayAddr == "" || cfg.MaxConcurrency < 1 || cfg.MaxConcurrency > 100 {
		return nil, fmt.Errorf("invalid worker configuration: gateway=%q node=%q max_concurrency=%d", cfg.GatewayAddr, cfg.NodeCode, cfg.MaxConcurrency)
	}
	return &cfg, nil
}
