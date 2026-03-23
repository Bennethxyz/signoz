package serviceaccount

import (
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/factory"
	"github.com/SigNoz/signoz/pkg/types/serviceaccounttypes"
)

type Config struct {
	Prefix string `mapstructure:"prefix"`
}

func NewConfigFactory() factory.ConfigFactory {
	return factory.NewConfigFactory(factory.MustNewName("serviceaccount"), newConfig)
}

func newConfig() factory.Config {
	return &Config{
		Prefix: "",
	}
}

func (c Config) Validate() error {
	if c.Prefix == "" {
		return errors.New(errors.TypeInvalidInput, serviceaccounttypes.ErrCodeServiceAccountInvalidConfig, "prefix cannot be empty")
	}

	return nil
}
