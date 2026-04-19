/**
 * BurnVault Main Application
 * Orchestrates UI, encryption, and communication
 */

class BurnVaultApp {
    constructor() {
        this.currentUser = null;
        this.userKeys = null;
        this.contacts = new Map();
        this.selectedRecipient = null;
        this.conversations = new Map();
        this.initializeEventListeners();
        this.checkAuthStatus();
    }

    /**
     * Initialize event listeners
     */
    initializeEventListeners() {
        // Prevent right-click and context menu
        document.addEventListener('contextmenu', (e) => e.preventDefault());

        // Prevent data caching
        window.addEventListener('beforeunload', () => {
            this.clearSensitiveData();
        });

        // Handle WebSocket events
        wsClient.on('message_received', (data) => this.handleMessageReceived(data));
        wsClient.on('file_received', (data) => this.handleFileReceived(data));
        wsClient.on('key_exchange_received', (data) => this.handleKeyExchange(data));
        wsClient.on('error', (error) => this.showNotification('Error', error.message, 'error'));
    }

    /**
     * Check if user is authenticated
     */
    async checkAuthStatus() {
        const token = localStorage.getItem('access_token');
        if (token) {
            await this.loadCurrentUser();
        }
    }

    /**
     * Load current user profile
     */
    async loadCurrentUser() {
        try {
            const profile = await apiClient.getUserProfile();
            this.currentUser = profile.user;

            // Connect WebSocket
            await wsClient.connect();

            // Show app section
            this.showSection('app');
            document.getElementById('current-username').textContent = this.currentUser.username;

            // Generate or load user's keys
            await this.initializeUserKeys();

            // Load initial data
            await this.loadMessages();
            await this.loadFiles();
            await this.loadContacts();
        } catch (error) {
            console.error('Failed to load user profile:', error);
            this.logout();
        }
    }

    /**
     * Initialize user cryptographic keys
     */
    async initializeUserKeys() {
        try {
            // Check if keys exist in localStorage
            let keys = this.getStoredKeys();

            if (!keys) {
                // Generate new key pair
                this.showNotification('Generating', 'Initializing encryption keys...', 'warning');
                const keyPair = await cryptoLib.generateRSAKeyPair();

                // Export public key
                const publicKeyJWK = await cryptoLib.exportPublicKey(keyPair.publicKey);

                keys = {
                    publicKey: keyPair.publicKey,
                    publicKeyJWK: publicKeyJWK,
                    privateKey: keyPair.privateKey
                };

                // Store public key on server
                // Note: Private key stays in memory only
                this.storeKeys(keys);
            }

            this.userKeys = keys;
            this.showNotification('Ready', 'Encryption initialized', 'success');
        } catch (error) {
            console.error('Key initialization error:', error);
            this.showNotification('Error', 'Failed to initialize encryption', 'error');
        }
    }

    /**
     * Get stored keys
     */
    getStoredKeys() {
        try {
            const stored = sessionStorage.getItem('user_keys');
            if (!stored) return null;

            // For simplicity, we store public key info
            // Private key must stay in memory
            return JSON.parse(stored);
        } catch (error) {
            return null;
        }
    }

    /**
     * Store keys
     */
    storeKeys(keys) {
        try {
            const toStore = {
                publicKeyJWK: keys.publicKeyJWK
            };
            sessionStorage.setItem('user_keys', JSON.stringify(toStore));
        } catch (error) {
            console.error('Failed to store keys:', error);
        }
    }

    /**
     * Handle login
     */
    async handleLogin() {
        const username = document.getElementById('login-username').value.trim();
        const password = document.getElementById('login-password').value;

        if (!username || !password) {
            this.showNotification('Validation', 'Please enter username and password', 'warning');
            return;
        }

        try {
            this.setLoadingState(true);
            const response = await apiClient.login(username, password);
            apiClient.setTokens(response.access, response.refresh);

            // Clear form
            document.getElementById('login-username').value = '';
            document.getElementById('login-password').value = '';

            // Load user
            await this.loadCurrentUser();
        } catch (error) {
            this.showNotification('Login Failed', error.message, 'error');
            this.setLoadingState(false);
        }
    }

    /**
     * Handle registration
     */
    async handleRegister() {
        const username = document.getElementById('register-username').value.trim();
        const email = document.getElementById('register-email').value.trim();
        const password = document.getElementById('register-password').value;
        const confirm = document.getElementById('register-confirm').value;

        if (!username || !email || !password || !confirm) {
            this.showNotification('Validation', 'Please fill all fields', 'warning');
            return;
        }

        if (password !== confirm) {
            this.showNotification('Validation', 'Passwords do not match', 'warning');
            return;
        }

        if (password.length < 8) {
            this.showNotification('Validation', 'Password must be at least 8 characters', 'warning');
            return;
        }

        try {
            this.setLoadingState(true);

            // Generate temporary keys for registration
            const keyPair = await cryptoLib.generateRSAKeyPair();
            const publicKeyJWK = await cryptoLib.exportPublicKey(keyPair.publicKey);

            const response = await apiClient.register(
                username,
                email,
                password,
                JSON.stringify(publicKeyJWK)
            );

            this.showNotification('Success', 'Account created! Please log in.', 'success');

            // Clear forms
            document.getElementById('register-username').value = '';
            document.getElementById('register-email').value = '';
            document.getElementById('register-password').value = '';
            document.getElementById('register-confirm').value = '';

            // Switch to login form
            this.toggleAuthForms();
            this.setLoadingState(false);
        } catch (error) {
            this.showNotification('Registration Failed', error.message, 'error');
            this.setLoadingState(false);
        }
    }

    /**
     * Handle logout
     */
    logout() {
        apiClient.clearTokens();
        wsClient.disconnect();
        this.clearSensitiveData();
        this.showSection('auth');
        this.currentUser = null;
        this.userKeys = null;
    }

    /**
     * Search for users
     */
    async searchUsers() {
        const query = document.getElementById('recipient-search').value.trim();

        if (!query || query.length < 3) {
            document.getElementById('search-results').innerHTML = '';
            return;
        }

        try {
            const users = await apiClient.searchUsers(query);
            this.displaySearchResults(users);
        } catch (error) {
            console.error('User search error:', error);
        }
    }

    /**
     * Display search results
     */
    displaySearchResults(users) {
        const container = document.getElementById('search-results');
        container.innerHTML = '';

        users.forEach(user => {
            const item = document.createElement('div');
            item.className = 'search-result-item';
            item.innerHTML = `
                <div>${user.username}</div>
                <small>${user.email}</small>
            `;
            item.onclick = () => this.selectRecipient(user);
            container.appendChild(item);
        });
    }

    /**
     * Select recipient for message
     */
    selectRecipient(user) {
        this.selectedRecipient = user;
        document.getElementById('recipient-info').classList.remove('hidden');
        document.getElementById('recipient-name').textContent = user.username;
        document.getElementById('recipient-search').value = '';
        document.getElementById('search-results').innerHTML = '';
    }

    /**
     * Clear selected recipient
     */
    clearRecipient() {
        this.selectedRecipient = null;
        document.getElementById('recipient-info').classList.add('hidden');
        document.getElementById('recipient-name').textContent = '';
        document.getElementById('message-content').value = '';
        document.getElementById('message-file').value = '';
        document.getElementById('file-name-display').innerHTML = '';
    }

    /**
     * Send encrypted message
     */
    async sendMessage() {
        if (!this.selectedRecipient) {
            this.showNotification('Error', 'Please select a recipient', 'error');
            return;
        }

        const content = document.getElementById('message-content').value.trim();
        if (!content) {
            this.showNotification('Error', 'Please enter a message', 'error');
            return;
        }

        try {
            this.setLoadingState(true);

            // Generate unique AES key for this message
            const messageKey = await cryptoLib.generateAESKey();

            // Encrypt message content
            const encrypted = await cryptoLib.encryptMessage(content, messageKey);

            // Get recipient's public key and encrypt the AES key
            const recipientProfile = await this.getRecipientProfile(this.selectedRecipient.id);
            const recipientPublicKey = await cryptoLib.importPublicKey(
                JSON.parse(recipientProfile.public_key)
            );

            const encryptedKey = await cryptoLib.encryptKeyWithPublicKey(
                messageKey,
                recipientPublicKey
            );

            // Send via API
            await apiClient.sendMessage(
                this.selectedRecipient.id,
                encrypted.encrypted,
                encryptedKey,
                encrypted.iv
            );

            // Also notify via WebSocket if connected
            if (wsClient.isConnected()) {
                wsClient.sendMessage(
                    this.selectedRecipient.id,
                    encrypted.encrypted,
                    encryptedKey,
                    encrypted.iv
                );
            }

            this.showNotification('Success', 'Message sent securely', 'success');
            this.clearRecipient();
            this.setLoadingState(false);

            // Clear sensitive data
            cryptoLib.clearSensitiveData(encrypted);
        } catch (error) {
            console.error('Send message error:', error);
            this.showNotification('Error', `Failed to send message: ${error.message}`, 'error');
            this.setLoadingState(false);
        }
    }

    /**
     * Get recipient profile
     */
    async getRecipientProfile(userId) {
        try {
            return await apiClient.request(`/api/profile/${userId}/`);
        } catch (error) {
            throw new Error('Failed to get recipient public key');
        }
    }

    /**
     * Handle received message
     */
    async handleMessageReceived(data) {
        try {
            const senderId = data.sender_id;
            const senderUsername = data.sender_username;
            const encryptedContent = data.encrypted_content;
            const encryptedKey = data.encrypted_key;
            const iv = data.iv;

            // Decrypt the AES key using private key
            const messageKey = await cryptoLib.decryptKeyWithPrivateKey(
                encryptedKey,
                this.userKeys.privateKey
            );

            // Decrypt message
            const content = await cryptoLib.decryptMessage(encryptedContent, iv, messageKey);

            // Display notification
            this.showNotification(
                `Message from ${senderUsername}`,
                content.substring(0, 50) + (content.length > 50 ? '...' : ''),
                'success'
            );

            // Add to conversation
            this.addMessageToConversation(senderId, senderUsername, content, true);

            // Auto-delete after reading (in real implementation)
            cryptoLib.clearSensitiveData(messageKey);
        } catch (error) {
            console.error('Error handling received message:', error);
            this.showNotification('Error', 'Failed to decrypt message', 'error');
        }
    }

    /**
     * Handle received file
     */
    async handleFileReceived(data) {
        this.showNotification(
            `File from ${data.sender_username}`,
            `${data.file_name} (${this.formatFileSize(data.file_size)})`,
            'success'
        );
    }

    /**
     * Handle key exchange
     */
    async handleKeyExchange(data) {
        const senderId = data.sender_id;
        const senderUsername = data.sender_username;

        try {
            // Store contact info
            const sender = {
                id: senderId,
                username: senderUsername,
                publicKey: JSON.parse(data.public_key)
            };

            this.contacts.set(senderId, sender);

            // Decrypt and store shared secret for future communication
            // (In production, implement proper key management)

            this.showNotification('Contact Added', `${senderUsername} added to contacts`, 'success');
        } catch (error) {
            console.error('Error handling key exchange:', error);
        }
    }

    /**
     * Add message to conversation
     */
    addMessageToConversation(userId, username, content, isIncoming) {
        const key = userId;

        if (!this.conversations.has(key)) {
            this.conversations.set(key, []);
        }

        const conversation = this.conversations.get(key);
        conversation.push({
            userId,
            username,
            content,
            isIncoming,
            timestamp: new Date()
        });
    }

    /**
     * Load messages from server
     */
    async loadMessages() {
        try {
            const messages = await apiClient.getMessages();
            const messagesList = document.getElementById('messages-list');

            if (messages.length === 0) {
                messagesList.innerHTML = `
                    <div class="empty-state">
                        <p>No messages yet</p>
                        <small>Start a new conversation to send encrypted messages</small>
                    </div>
                `;
                return;
            }

            messagesList.innerHTML = '';

            messages.forEach(message => {
                const item = document.createElement('div');
                item.className = 'message-item';
                item.innerHTML = `
                    <div class="item-header">
                        <span class="item-from">${message.sender_username}</span>
                        <span class="item-time">${this.formatDate(message.created_at)}</span>
                    </div>
                    <div class="item-preview">${message.is_read ? '✓ Read' : '● New'}</div>
                `;
                messagesList.appendChild(item);
            });
        } catch (error) {
            console.error('Error loading messages:', error);
        }
    }

    /**
     * Load files from server
     */
    async loadFiles() {
        try {
            const files = await apiClient.getFiles();
            const filesList = document.getElementById('files-list');

            if (files.length === 0) {
                filesList.innerHTML = `
                    <div class="empty-state">
                        <p>No files</p>
                        <small>File transfers appear here</small>
                    </div>
                `;
                return;
            }

            filesList.innerHTML = '';

            files.forEach(file => {
                const item = document.createElement('div');
                item.className = 'file-item';
                item.innerHTML = `
                    <div class="item-header">
                        <span class="item-from">📁 ${file.file_name}</span>
                        <span class="item-time">${this.formatFileSize(file.file_size)}</span>
                    </div>
                    <div class="item-preview">From: ${file.sender_username}</div>
                `;
                item.onclick = () => this.downloadFile(file.id, file.file_name);
                filesList.appendChild(item);
            });
        } catch (error) {
            console.error('Error loading files:', error);
        }
    }

    /**
     * Load contacts
     */
    async loadContacts() {
        try {
            const contacts = await apiClient.getContacts();
            const contactsList = document.getElementById('contacts-list');

            if (contacts.length === 0) {
                contactsList.innerHTML = `
                    <div class="empty-state">
                        <p>No contacts yet</p>
                        <small>Your contacts will appear here</small>
                    </div>
                `;
                return;
            }

            contactsList.innerHTML = '';

            contacts.forEach(contact => {
                const item = document.createElement('div');
                item.className = 'contact-item';
                item.innerHTML = `
                    <div class="item-header">
                        <span class="item-from">👤 ${contact.contact_user_username}</span>
                    </div>
                    <div class="item-preview">Encrypted connection active</div>
                `;
                contactsList.appendChild(item);
            });
        } catch (error) {
            console.error('Error loading contacts:', error);
        }
    }

    /**
     * Download file
     */
    async downloadFile(fileId, fileName) {
        try {
            this.setLoadingState(true);

            const fileData = await apiClient.downloadFile(fileId);

            // Decrypt file
            const encryptedFile = this.hexToArrayBuffer(fileData.encrypted_file);
            const fileKey = await cryptoLib.decryptKeyWithPrivateKey(
                fileData.encrypted_key,
                this.userKeys.privateKey
            );

            const decrypted = await cryptoLib.decryptMessage(
                this.arrayBufferToHex(encryptedFile),
                fileData.iv,
                fileKey
            );

            // Download decrypted file
            this.downloadBlob(new Blob([decrypted]), fileName);

            this.showNotification('Success', 'File downloaded and decrypted', 'success');
            this.setLoadingState(false);
        } catch (error) {
            console.error('File download error:', error);
            this.showNotification('Error', 'Failed to download file', 'error');
            this.setLoadingState(false);
        }
    }

    /**
     * Download blob
     */
    downloadBlob(blob, fileName) {
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = fileName;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
    }

    /**
     * Show notification
     */
    showNotification(title, message, type = 'info') {
        const container = document.getElementById('notification-container');

        const notification = document.createElement('div');
        notification.className = `notification ${type}`;
        notification.innerHTML = `
            <div class="notification-title">${title}</div>
            <div class="notification-message">${message}</div>
        `;

        container.appendChild(notification);

        setTimeout(() => {
            notification.remove();
        }, 5000);
    }

    /**
     * Switch between sections
     */
    showSection(sectionName) {
        document.getElementById('auth-section').classList.toggle('hidden', sectionName !== 'auth');
        document.getElementById('app-section').classList.toggle('hidden', sectionName !== 'app');
    }

    /**
     * Switch between tabs
     */
    switchTab(tabName) {
        // Hide all tabs
        document.querySelectorAll('.tab-content').forEach(tab => {
            tab.classList.remove('active');
        });

        // Deactivate all nav items
        document.querySelectorAll('.nav-item').forEach(item => {
            item.classList.remove('active');
        });

        // Show selected tab
        const tabElement = document.getElementById(`${tabName}-tab`);
        if (tabElement) {
            tabElement.classList.add('active');
        }

        // Activate nav item
        event.target.classList.add('active');
    }

    /**
     * Toggle auth forms
     */
    toggleAuthForms() {
        document.getElementById('login-form').classList.toggle('active');
        document.getElementById('register-form').classList.toggle('active');
    }

    /**
     * Set loading state
     */
    setLoadingState(isLoading) {
        const indicator = document.getElementById('loading-indicator');
        if (isLoading) {
            indicator.style.display = 'block';
        } else {
            indicator.style.display = 'none';
        }
    }

    /**
     * Format date
     */
    formatDate(dateString) {
        const date = new Date(dateString);
        const now = new Date();
        const diffMs = now - date;
        const diffMins = Math.floor(diffMs / 60000);

        if (diffMins < 1) return 'Just now';
        if (diffMins < 60) return `${diffMins}m ago`;
        if (diffMins < 1440) return `${Math.floor(diffMins / 60)}h ago`;
        return date.toLocaleDateString();
    }

    /**
     * Format file size
     */
    formatFileSize(bytes) {
        if (bytes === 0) return '0 Bytes';
        const k = 1024;
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return Math.round(bytes / Math.pow(k, i) * 100) / 100 + ' ' + sizes[i];
    }

    /**
     * Clear sensitive data
     */
    clearSensitiveData() {
        // Clear form inputs
        document.querySelectorAll('input[type="password"]').forEach(input => {
            input.value = '';
        });

        // Clear message content
        const messageContent = document.getElementById('message-content');
        if (messageContent) {
            messageContent.value = '';
        }
    }

    /**
     * Convert hex to ArrayBuffer
     */
    hexToArrayBuffer(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < hex.length; i += 2) {
            bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
        }
        return bytes.buffer;
    }

    /**
     * Convert ArrayBuffer to hex
     */
    arrayBufferToHex(buffer) {
        return Array.from(new Uint8Array(buffer))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }
}

// Initialize app when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    window.app = new BurnVaultApp();

    // Attach global functions for HTML onclick
    window.handleLogin = () => app.handleLogin();
    window.handleRegister = () => app.handleRegister();
    window.handleLogout = () => app.logout();
    window.toggleAuthForms = () => app.toggleAuthForms();
    window.switchTab = (tabName) => app.switchTab(tabName);
    window.sendMessage = () => app.sendMessage();
    window.clearRecipient = () => app.clearRecipient();

    // Search users with debounce
    let searchTimeout;
    document.getElementById('recipient-search')?.addEventListener('input', () => {
        clearTimeout(searchTimeout);
        searchTimeout = setTimeout(() => app.searchUsers(), 300);
    });

    // File input listener
    document.getElementById('message-file')?.addEventListener('change', (e) => {
        const file = e.target.files[0];
        if (file) {
            document.getElementById('file-name-display').innerHTML = `✓ ${file.name}`;
        }
    });
});
