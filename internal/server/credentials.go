package server

import (
	"errors"
	"fmt"
	"strings"

	"hemwire/internal/auth/htpasswd"
	"hemwire/internal/config"
	"hemwire/internal/logging"
)

// credentialSet — неизменяемый снимок учётных данных конфигурации.
//
// Снимок содержит общие файлы htpasswd и файлы отдельных правил. Он
// публикуется вместе с конфигурацией и правилами, поэтому все решения об
// аутентификации одного согласования принимаются по одному поколению
// настроек: перечитывание конфигурации не смешивает файлы разных версий.
type credentialSet struct {
	// global — общие файлы htpasswd конфигурации.
	global *htpasswd.File
	// byRule — файлы htpasswd отдельных правил.
	byRule map[*config.Rule]*htpasswd.File
	// files — все файлы конфигурации: общие и относящиеся к правилам.
	//
	// Первичная аутентификация проверяется по этому набору: пароль должен
	// подходить хотя бы к одному из файлов. Требование принадлежности к
	// файлу правила проверяется позже, когда правило уже выбрано.
	files []*htpasswd.File
}

// ValidateCredentials проверяет доступность и формат всех файлов без запуска сервера.
func ValidateCredentials(cfg *config.Config) error {
	_, err := loadCredentials(cfg, logging.NewDefault())
	return err
}

// loadCredentials загружает учётные данные конфигурации.
//
// Файлы правил загружаются вместе с общими файлами: ошибка загрузки любого
// файла отклоняет конфигурацию целиком, поэтому частично применённые
// учётные данные не публикуются.
func loadCredentials(cfg *config.Config, logger *logging.Logger) (*credentialSet, error) {
	for _, rules := range [][]*config.Rule{cfg.ClientRules, cfg.SocksRules} {
		for _, rule := range rules {
			if err := rule.ValidateReplyPolicy(); err != nil {
				return nil, fmt.Errorf("rule %d: %w", rule.Line, err)
			}
		}
	}
	set := &credentialSet{
		global: htpasswd.New(),
		byRule: make(map[*config.Rule]*htpasswd.File),
	}

	global, err := htpasswd.LoadFiles(cfg.PasswordFiles)
	if err != nil {
		return nil, err
	}
	set.global = global
	set.files = append(set.files, global)
	for _, warning := range global.Warnings() {
		logger.Warn("htpasswd warning", "file", strings.Join(global.Sources(), ","), "warning", warning)
	}

	for _, rule := range cfg.SocksRules {
		if len(rule.PasswordFiles) == 0 {
			continue
		}
		files, err := htpasswd.LoadFiles(rule.PasswordFiles)
		if err != nil {
			return nil, fmt.Errorf("rule %d: credential file: %w", rule.Line, err)
		}
		set.byRule[rule] = files
		set.files = append(set.files, files)
		for _, warning := range files.Warnings() {
			logger.Warn("htpasswd warning", "file", strings.Join(files.Sources(), ","), "warning", warning)
		}
	}
	return set, nil
}

// effectiveFile возвращает файл учётных данных, действующий для правила.
//
// Правило с собственными файлами использует только их. Правило без
// собственных файлов использует общие файлы конфигурации.
func (c *credentialSet) effectiveFile(rule *config.Rule) *htpasswd.File {
	if c == nil {
		return nil
	}
	if rule != nil {
		if files, ok := c.byRule[rule]; ok {
			return files
		}
	}
	return c.global
}

// verifyPrimary проверяет учётные данные по объединённому набору файлов.
//
// Пароль принимается, если он подходит хотя бы к одному файлу: на этом
// этапе ещё неизвестно, какое правило применится к запросу, поэтому
// принадлежность к файлу правила не проверяется.
//
// Функция не проверяет принадлежность пользователя к файлу правила: это
// делается после выбора правила, когда известно, какое правило применяется.
func (c *credentialSet) verifyPrimary(user, password string) (*htpasswd.File, error) {
	if c == nil || len(c.files) == 0 {
		return nil, errors.New("no credential file configured")
	}
	var lastErr error
	for _, files := range c.files {
		if files == nil || files.Users() == 0 {
			continue
		}
		if err := files.Verify(user, password); err == nil {
			return files, nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		return nil, errors.New("no credential file configured")
	}
	return nil, lastErr
}

// verifyRule проверяет учётные данные по файлу правила.
//
// Требование действующего для правила файла: пароль, принятый общим набором,
// не подтверждает принадлежность к правилу с собственными файлами.
func (c *credentialSet) verifyRule(rule *config.Rule, user, password string) error {
	files := c.effectiveFile(rule)
	if files == nil || files.Users() == 0 {
		return errors.New("no credential file configured for the rule")
	}
	return files.Verify(user, password)
}
