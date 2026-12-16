import { Shield, Mail, HardDrive } from 'lucide-react'
import { useAuth } from '../../hooks/useAuth'
import './LoginScreen.css'

export default function LoginScreen() {
    const { login, loginDemo, error } = useAuth()

    return (
        <div className="login-screen">
            <div className="login-container">
                <div className="login-header">
                    <div className="login-logo">
                        <Shield size={48} />
                    </div>
                    <h1>QuMail</h1>
                    <p className="login-tagline">Quantum Secure Email</p>
                </div>

                <div className="login-features">
                    <div className="feature">
                        <span className="feature-icon"></span>
                        <div>
                            <strong>One-Time Pad</strong>
                            <p>Information-theoretic security</p>
                        </div>
                    </div>
                    <div className="feature">
                        <span className="feature-icon"></span>
                        <div>
                            <strong>Quantum-Aided AES</strong>
                            <p>QKD-derived encryption keys</p>
                        </div>
                    </div>
                    <div className="feature">
                        <span className="feature-icon"></span>
                        <div>
                            <strong>Post-Quantum Crypto</strong>
                            <p>Future-proof protection</p>
                        </div>
                    </div>
                </div>

                {error && (
                    <div
                        style={{
                            background: 'rgba(239, 68, 68, 0.14)',
                            border: '1px solid rgba(239, 68, 68, 0.45)',
                            color: '#fca5a5',
                            borderRadius: '8px',
                            padding: '0.65rem 0.9rem',
                            fontSize: '0.84rem',
                            marginBottom: '1rem',
                        }}
                    >
                        {error}
                    </div>
                )}

                <div className="login-actions">
                    <button className="login-button gmail" onClick={() => login('gmail')}>
                        <Mail size={20} />
                        <span>Continue with Gmail</span>
                    </button>
                    <button className="login-button yahoo" onClick={() => login('yahoo')}>
                        <Mail size={20} />
                        <span>Continue with Yahoo Mail</span>
                    </button>
                    <button
                        className="login-button"
                        onClick={() => loginDemo()}
                        style={{
                            background: 'linear-gradient(135deg, #6366f1 0%, #8b5cf6 100%)',
                            color: '#fff',
                            border: 'none',
                        }}
                    >
                        <HardDrive size={20} />
                        <span>Enter Local Quantum Sandbox (QuDrive &amp; Threat Intel)</span>
                    </button>
                </div>

                <p className="login-note">
                    Your emails are encrypted end-to-end. Email servers never see your content.
                </p>
            </div>

            <div className="login-bg-gradient"></div>
        </div>
    )
}
