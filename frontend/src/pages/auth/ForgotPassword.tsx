import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { Alert } from '../../components/UI/Alert';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';

export const ForgotPassword: React.FC = () => {
  const [email, setEmail] = useState('');
  const [sent, setSent] = useState(false);

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-950 p-4">
      <div className="w-full max-w-md">
        <Card title="Reset Password" subtitle="Contact your Organization Admin or enter your email">
          {sent ? (
            <Alert variant="success" message={`If ${email} exists, password reset instructions have been queued.`} />
          ) : (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setSent(true);
              }}
              className="space-y-4"
            >
              <input
                type="email"
                required
                placeholder="you@domain.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
              <Button type="submit" className="w-full">Request Reset</Button>
            </form>
          )}
          <div className="mt-4 text-center text-xs">
            <Link to="/login" className="text-cyan-400 hover:underline">Back to Sign In</Link>
          </div>
        </Card>
      </div>
    </div>
  );
};
