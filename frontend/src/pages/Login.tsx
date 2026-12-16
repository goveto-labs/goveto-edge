import type { AuthMethods } from '@/api';

import { Button, Input, InputOTP, useOverlayState } from '@heroui/react';
import { Globe, KeyRound, Loader2, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';

import { ApiError, authApi } from '@/api';
import { DialogFooter, DialogShell } from '@/components/DialogShell.tsx';
import { FormError, FormField } from '@/components/FormField.tsx';
import { useAuth } from '@/hooks/useAuth.ts';
import { useSystemTheme } from '@/hooks/useSystemTheme.ts';

function isTotpRequired(err: unknown): boolean {
    return (
        err instanceof ApiError &&
        err.status === 401 &&
        err.message.toLowerCase().includes('totp code is required')
    );
}

export default function Login() {
    useSystemTheme();
    const navigate = useNavigate();
    const [searchParams] = useSearchParams();
    const { login } = useAuth();
    const [challenge, setChallenge] = useState(searchParams.get('sso_totp') ?? '');
    const otpModal = useOverlayState({ defaultOpen: Boolean(challenge) });
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [code, setCode] = useState('');
    const [error, setError] = useState('');
    const [otpError, setOtpError] = useState('');
    const [loading, setLoading] = useState(false);
    const [methods, setMethods] = useState<AuthMethods>({
        local_login_enabled: true,
        registration_enabled: false,
        providers: [],
    });

    useEffect(() => {
        let active = true;
        authApi
            .methods()
            .then((result) => {
                if (active) setMethods(result);
            })
            .catch(() => undefined);
        return () => {
            active = false;
        };
    }, []);

    const authError = searchParams.get('auth_error') ?? '';

    const completeLogin = async (otp?: string) => {
        await login({ email, password, code: otp });
        otpModal.close();
        navigate('/');
    };

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        setError('');
        setOtpError('');
        setLoading(true);
        try {
            setChallenge('');
            await completeLogin();
        } catch (err) {
            if (isTotpRequired(err)) {
                setCode('');
                setOtpError('');
                otpModal.open();
            } else {
                setError(
                    err instanceof ApiError
                        ? err.message
                        : err instanceof Error
                          ? err.message
                          : 'Login failed'
                );
            }
        } finally {
            setLoading(false);
        }
    };

    const handleOtpSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        if (challenge ? !code.trim() : code.length !== 6) {
            setOtpError('Enter the 6-digit code from your authenticator app.');
            return;
        }
        setOtpError('');
        setLoading(true);
        try {
            if (challenge) {
                const result = await authApi.externalTOTP(challenge, code);
                window.location.replace(result.return_to);
            } else {
                await completeLogin(code);
            }
        } catch (err) {
            setOtpError(
                err instanceof ApiError
                    ? err.message
                    : err instanceof Error
                      ? err.message
                      : 'Invalid code'
            );
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className='grid h-full bg-background text-foreground'>
            <main className='relative flex flex-col justify-center overflow-hidden bg-background px-6 py-12 sm:px-10 lg:px-16'>
                <div className='mx-auto w-full max-w-95'>
                    <div className='mb-10 flex items-center gap-2.5 lg:hidden'>
                        <div className='flex h-9 w-9 items-center justify-center rounded-xl bg-accent text-accent-foreground'>
                            <Globe aria-hidden='true' className='h-4 w-4' />
                        </div>
                        <span className='text-lg font-semibold tracking-tight'>Goveto Edge</span>
                    </div>

                    <div className='mb-8 space-y-2'>
                        <h2 className='text-2xl font-semibold tracking-tight sm:text-[1.75rem]'>
                            Sign in
                        </h2>
                        <p className='text-sm text-muted'>
                            {methods.local_login_enabled
                                ? 'Sign in with your email and password.'
                                : 'Choose an identity provider to continue.'}
                        </p>
                    </div>

                    {(error || authError) && (
                        <div
                            className='mb-5 rounded-xl border border-danger/20 bg-danger/10 px-4 py-3 text-sm text-danger'
                            role='alert'
                        >
                            {error || authError}
                        </div>
                    )}

                    {methods.local_login_enabled && (
                        <form className='flex flex-col gap-4' onSubmit={handleSubmit}>
                            <FormField htmlFor='login-email' label='Email' required>
                                <Input
                                    autoComplete='email'
                                    autoFocus
                                    id='login-email'
                                    placeholder='you@company.com'
                                    required
                                    spellCheck={false}
                                    type='email'
                                    value={email}
                                    onChange={(e) => setEmail(e.target.value)}
                                />
                            </FormField>
                            <FormField htmlFor='login-password' label='Password' required>
                                <Input
                                    autoComplete='current-password'
                                    id='login-password'
                                    placeholder='••••••••'
                                    required
                                    type='password'
                                    value={password}
                                    onChange={(e) => setPassword(e.target.value)}
                                />
                            </FormField>

                            <Button fullWidth isDisabled={loading} type='submit' variant='primary'>
                                {loading && !otpModal.isOpen ? (
                                    <span className='flex items-center justify-center gap-2'>
                                        <Loader2
                                            aria-hidden='true'
                                            className='h-4 w-4 animate-spin'
                                        />
                                        Signing in…
                                    </span>
                                ) : (
                                    'Sign in'
                                )}
                            </Button>
                        </form>
                    )}

                    {methods.providers.length > 0 && (
                        <div className={methods.local_login_enabled ? 'mt-5' : undefined}>
                            {methods.local_login_enabled && (
                                <div className='mb-5 flex items-center gap-3 text-xs text-muted'>
                                    <div className='h-px flex-1 bg-border' />
                                    <span>or</span>
                                    <div className='h-px flex-1 bg-border' />
                                </div>
                            )}
                            <div className='space-y-2.5'>
                                {methods.providers.map((provider) => (
                                    <Button
                                        fullWidth
                                        key={provider.id}
                                        variant='secondary'
                                        onPress={() => window.location.assign(provider.start_url)}
                                    >
                                        <KeyRound aria-hidden='true' className='h-4 w-4' />
                                        Continue with {provider.provider_name}
                                    </Button>
                                ))}
                            </div>
                        </div>
                    )}

                    {methods.local_login_enabled && methods.registration_enabled && (
                        <p className='mt-8 text-center text-sm text-muted'>
                            No account?{' '}
                            <Link
                                className='font-medium text-accent underline-offset-4 transition-colors hover:underline'
                                to='/register'
                            >
                                Register
                            </Link>
                        </p>
                    )}
                </div>

                <p className='absolute bottom-6 left-0 right-0 text-center text-xs text-muted/70 lg:left-auto lg:right-10 lg:text-right'>
                    Edge delivery control plane
                </p>
            </main>

            <DialogShell
                clusterContext='none'
                icon={<ShieldCheck aria-hidden='true' className='h-5 w-5' />}
                isOpen={otpModal.isOpen}
                size='sm'
                subtitle={
                    challenge
                        ? 'Enter an authenticator or recovery code.'
                        : 'Enter the 6-digit code from your authenticator app.'
                }
                title='Two-factor authentication'
                onOpenChange={(open) => {
                    if (!open) {
                        if (challenge) {
                            setChallenge('');
                            navigate('/login', { replace: true });
                        }
                        setCode('');
                        setOtpError('');
                    }
                    otpModal.setOpen(open);
                }}
            >
                <form className='flex flex-col' onSubmit={handleOtpSubmit}>
                    <div className='space-y-4 p-6'>
                        {otpError && <FormError message={otpError} />}
                        <FormField label='Verification code'>
                            <div className='flex justify-center py-2'>
                                {challenge ? (
                                    <Input
                                        aria-label='Authenticator or recovery code'
                                        autoComplete='one-time-code'
                                        value={code}
                                        onChange={(event) => setCode(event.target.value)}
                                    />
                                ) : (
                                    <InputOTP
                                        autoFocus
                                        maxLength={6}
                                        value={code}
                                        onChange={setCode}
                                    >
                                        <InputOTP.Group>
                                            <InputOTP.Slot index={0} />
                                            <InputOTP.Slot index={1} />
                                            <InputOTP.Slot index={2} />
                                        </InputOTP.Group>
                                        <InputOTP.Separator />
                                        <InputOTP.Group>
                                            <InputOTP.Slot index={3} />
                                            <InputOTP.Slot index={4} />
                                            <InputOTP.Slot index={5} />
                                        </InputOTP.Group>
                                    </InputOTP>
                                )}
                            </div>
                        </FormField>
                    </div>
                    <DialogFooter>
                        <Button
                            isDisabled={loading}
                            type='button'
                            variant='ghost'
                            onPress={() => {
                                if (challenge) {
                                    setChallenge('');
                                    navigate('/login', { replace: true });
                                }
                                otpModal.close();
                            }}
                        >
                            Cancel
                        </Button>
                        <Button
                            isDisabled={loading || (challenge ? !code.trim() : code.length !== 6)}
                            type='submit'
                            variant='primary'
                        >
                            {loading ? (
                                <span className='flex items-center justify-center gap-2'>
                                    <Loader2 aria-hidden='true' className='h-4 w-4 animate-spin' />
                                    Verifying…
                                </span>
                            ) : (
                                'Verify'
                            )}
                        </Button>
                    </DialogFooter>
                </form>
            </DialogShell>
        </div>
    );
}
