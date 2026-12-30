package oauth2server

import (
	"context"
	"maps"
	"sync"
)

// MemoryStore is a concurrency-safe in-memory implementation of every OAuth 2.0
// repository interface, including atomic authorization code consumption,
// auth-code replay token revocation, and constant-time client secret comparison.
//
// It is suitable for tests, examples, and single-process prototypes. Production
// deployments should implement the repository interfaces against durable storage.
type MemoryStore struct {
	mu sync.RWMutex

	clients        map[string]*ClientEntity
	clientSecrets  map[string]string
	scopes         map[string]Scope
	users          map[string]string // username -> password
	userIDs        map[string]string // username -> user ID
	accessTokens   map[string]AccessToken
	revokedAccess  map[string]bool
	refreshTokens  map[string]RefreshToken
	revokedRefresh map[string]bool
	authCodes      map[string]AuthCode
	revokedCodes   map[string]bool
	codeTokens     map[string][]tokenLink
	deviceCodes    map[string]DeviceCode
	revokedDevices map[string]bool

	// DisableRefreshTokens causes NewRefreshToken to return (nil, nil).
	DisableRefreshTokens bool

	// ScopeFinalizer optionally customizes FinalizeScopes behaviour.
	ScopeFinalizer func(ctx context.Context, scopes []Scope, grantType string, client Client, userID, authCodeID string) ([]Scope, error)
}

type tokenLink struct {
	accessTokenID  string
	refreshTokenID string
}

// NewMemoryStore creates an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		clients:        make(map[string]*ClientEntity),
		clientSecrets:  make(map[string]string),
		scopes:         make(map[string]Scope),
		users:          make(map[string]string),
		userIDs:        make(map[string]string),
		accessTokens:   make(map[string]AccessToken),
		revokedAccess:  make(map[string]bool),
		refreshTokens:  make(map[string]RefreshToken),
		revokedRefresh: make(map[string]bool),
		authCodes:      make(map[string]AuthCode),
		revokedCodes:   make(map[string]bool),
		codeTokens:     make(map[string][]tokenLink),
		deviceCodes:    make(map[string]DeviceCode),
		revokedDevices: make(map[string]bool),
	}
}

// AddClient registers a client and optional secret (empty for public clients).
func (m *MemoryStore) AddClient(client *ClientEntity, secret string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clients[client.ID] = client
	delete(m.clientSecrets, client.ID)
	if secret != "" {
		m.clientSecrets[client.ID] = secret
	}
}

// AddScope registers a valid OAuth 2.0 scope identifier.
func (m *MemoryStore) AddScope(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scopes[id] = ScopeEntity{ID: id}
}

// AddUser registers a test user for the legacy Password grant.
func (m *MemoryStore) AddUser(username, password, userID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[username] = password
	m.userIDs[username] = userID
}

// GetClient implements ClientRepository.
func (m *MemoryStore) GetClient(_ context.Context, clientID string) (Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.clients[clientID]
	if !ok {
		return nil, nil
	}
	return c, nil
}

// ValidateClient implements ClientRepository with constant-time secret comparison.
func (m *MemoryStore) ValidateClient(_ context.Context, clientID, clientSecret, grantType string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.clients[clientID]
	if !ok {
		return false, nil
	}
	if grantType != "" && !c.SupportsGrantType(grantType) {
		return false, nil
	}
	if !c.Confidential {
		return true, nil
	}
	expected, hasSecret := m.clientSecrets[clientID]
	if !hasSecret {
		return false, nil
	}
	return ConstantTimeEqual(expected, clientSecret), nil
}

// GetScope implements ScopeRepository.
func (m *MemoryStore) GetScope(_ context.Context, identifier string) (Scope, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.scopes[identifier], nil
}

// FinalizeScopes implements ScopeRepository.
func (m *MemoryStore) FinalizeScopes(ctx context.Context, scopes []Scope, grantType string, client Client, userID, authCodeID string) ([]Scope, error) {
	if m.ScopeFinalizer != nil {
		return m.ScopeFinalizer(ctx, scopes, grantType, client, userID, authCodeID)
	}
	return scopes, nil
}

// NewAccessToken implements AccessTokenRepository.
func (m *MemoryStore) NewAccessToken(_ context.Context, client Client, scopes []Scope, userID string) (AccessToken, error) {
	tok := &AccessTokenEntity{}
	tok.SetClient(client)
	tok.SetUserIdentifier(userID)
	for _, s := range scopes {
		tok.AddScope(s)
	}
	return tok, nil
}

// PersistNewAccessToken implements AccessTokenRepository.
func (m *MemoryStore) PersistNewAccessToken(_ context.Context, token AccessToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.accessTokens[token.Identifier()]; exists {
		return ErrUniqueTokenIdentifier
	}
	m.accessTokens[token.Identifier()] = token
	return nil
}

// RevokeAccessToken implements AccessTokenRepository.
func (m *MemoryStore) RevokeAccessToken(_ context.Context, tokenID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokedAccess[tokenID] = true
	return nil
}

// IsAccessTokenRevoked implements AccessTokenRepository.
func (m *MemoryStore) IsAccessTokenRevoked(_ context.Context, tokenID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revokedAccess[tokenID], nil
}

// NewRefreshToken implements RefreshTokenRepository.
func (m *MemoryStore) NewRefreshToken(_ context.Context) (RefreshToken, error) {
	if m.DisableRefreshTokens {
		return nil, nil
	}
	return &RefreshTokenEntity{}, nil
}

// PersistNewRefreshToken implements RefreshTokenRepository.
func (m *MemoryStore) PersistNewRefreshToken(_ context.Context, token RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.refreshTokens[token.Identifier()]; exists {
		return ErrUniqueTokenIdentifier
	}
	m.refreshTokens[token.Identifier()] = token
	return nil
}

// RevokeRefreshToken implements RefreshTokenRepository.
func (m *MemoryStore) RevokeRefreshToken(_ context.Context, tokenID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokedRefresh[tokenID] = true
	return nil
}

// IsRefreshTokenRevoked implements RefreshTokenRepository.
func (m *MemoryStore) IsRefreshTokenRevoked(_ context.Context, tokenID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revokedRefresh[tokenID], nil
}

// NewAuthCode implements AuthCodeRepository.
func (m *MemoryStore) NewAuthCode(_ context.Context) (AuthCode, error) {
	return &AuthCodeEntity{}, nil
}

// PersistNewAuthCode implements AuthCodeRepository.
func (m *MemoryStore) PersistNewAuthCode(_ context.Context, code AuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.authCodes[code.Identifier()]; exists {
		return ErrUniqueTokenIdentifier
	}
	m.authCodes[code.Identifier()] = code
	return nil
}

// RevokeAuthCode implements AuthCodeRepository.
func (m *MemoryStore) RevokeAuthCode(_ context.Context, codeID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokedCodes[codeID] = true
	return nil
}

// IsAuthCodeRevoked implements AuthCodeRepository.
func (m *MemoryStore) IsAuthCodeRevoked(_ context.Context, codeID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revokedCodes[codeID], nil
}

// ConsumeAuthCode implements AuthCodeConsumer atomically.
func (m *MemoryStore) ConsumeAuthCode(_ context.Context, codeID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revokedCodes[codeID] {
		return true, nil
	}
	m.revokedCodes[codeID] = true
	return false, nil
}

// RecordAuthCodeTokens implements AuthCodeTokenTracker.
func (m *MemoryStore) RecordAuthCodeTokens(_ context.Context, authCodeID, accessTokenID, refreshTokenID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codeTokens[authCodeID] = append(m.codeTokens[authCodeID], tokenLink{
		accessTokenID:  accessTokenID,
		refreshTokenID: refreshTokenID,
	})
	return nil
}

// RevokeTokensForAuthCode implements AuthCodeTokenTracker.
func (m *MemoryStore) RevokeTokensForAuthCode(_ context.Context, authCodeID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, link := range m.codeTokens[authCodeID] {
		if link.accessTokenID != "" {
			m.revokedAccess[link.accessTokenID] = true
		}
		if link.refreshTokenID != "" {
			m.revokedRefresh[link.refreshTokenID] = true
		}
	}
	return nil
}

// GetUserByCredentials implements UserRepository with constant-time password comparison.
func (m *MemoryStore) GetUserByCredentials(_ context.Context, username, password, _ string, _ Client) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	expected, ok := m.users[username]
	if !ok || !ConstantTimeEqual(expected, password) {
		return nil, nil
	}
	return UserEntity{ID: m.userIDs[username]}, nil
}

// NewDeviceCode implements DeviceCodeRepository.
func (m *MemoryStore) NewDeviceCode(_ context.Context) (DeviceCode, error) {
	return &DeviceCodeEntity{}, nil
}

// PersistDeviceCode implements DeviceCodeRepository.
func (m *MemoryStore) PersistDeviceCode(_ context.Context, code DeviceCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entity, ok := code.(*DeviceCodeEntity); ok {
		copy := *entity
		copy.scopes = entity.Scopes()
		copy.scopeIDs = maps.Clone(entity.scopeIDs)
		code = &copy
	}
	m.deviceCodes[code.Identifier()] = code
	return nil
}

// GetDeviceCode implements DeviceCodeRepository.
func (m *MemoryStore) GetDeviceCode(_ context.Context, deviceCode string) (DeviceCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	code := m.deviceCodes[deviceCode]
	if entity, ok := code.(*DeviceCodeEntity); ok {
		copy := *entity
		copy.scopes = entity.Scopes()
		copy.scopeIDs = maps.Clone(entity.scopeIDs)
		return &copy, nil
	}
	return code, nil
}

// RevokeDeviceCode implements DeviceCodeRepository.
func (m *MemoryStore) RevokeDeviceCode(_ context.Context, codeID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokedDevices[codeID] = true
	return nil
}

// IsDeviceCodeRevoked implements DeviceCodeRepository.
func (m *MemoryStore) IsDeviceCodeRevoked(_ context.Context, codeID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revokedDevices[codeID], nil
}

var (
	_ ClientRepository       = (*MemoryStore)(nil)
	_ ScopeRepository        = (*MemoryStore)(nil)
	_ AccessTokenRepository  = (*MemoryStore)(nil)
	_ RefreshTokenRepository = (*MemoryStore)(nil)
	_ AuthCodeRepository     = (*MemoryStore)(nil)
	_ AuthCodeConsumer       = (*MemoryStore)(nil)
	_ AuthCodeTokenTracker   = (*MemoryStore)(nil)
	_ UserRepository         = (*MemoryStore)(nil)
	_ DeviceCodeRepository   = (*MemoryStore)(nil)
)

// ConsumeDeviceCode atomically checks and marks the identifier as used.
func (m *MemoryStore) ConsumeDeviceCode(ctx context.Context, id string) (alreadyConsumed bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	alreadyConsumed = m.revokedDevices[id]
	m.revokedDevices[id] = true
	return alreadyConsumed, nil
}

// ConsumeRefreshToken atomically checks and marks the identifier as used.
func (m *MemoryStore) ConsumeRefreshToken(ctx context.Context, id string) (alreadyConsumed bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	alreadyConsumed = m.revokedRefresh[id]
	m.revokedRefresh[id] = true
	return alreadyConsumed, nil
}
