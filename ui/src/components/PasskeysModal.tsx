import { useCallback, useEffect, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Button,
  Group,
  Modal,
  Paper,
  PasswordInput,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { IconKey, IconPlus, IconTrash } from '@tabler/icons-react';
import { api, formatAge, PasskeySummary } from '../api/client';
import { createPasskeyCredential, passkeySupported } from '../utils/webauthn';

interface Props {
  opened: boolean;
  onClose: () => void;
}

export function PasskeysModal({ opened, onClose }: Props) {
  const [items, setItems] = useState<PasskeySummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [label, setLabel] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listPasskeys();
      setItems(res.passkeys ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load passkeys');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (opened) {
      void load();
    }
  }, [opened, load]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const opts = await api.beginPasskeyRegister(password);
      setPassword('');
      const cred = await createPasskeyCredential(opts);
      const added = await api.finishPasskeyRegister(cred, label);
      setItems((prev) => [...prev, added]);
      setLabel('');
      notifications.show({ color: 'teal', title: 'Passkey added', message: `Registered "${added.label}".` });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey registration failed');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (item: PasskeySummary) => {
    setError(null);
    try {
      await api.deletePasskey(item.id);
      setItems((prev) => prev.filter((x) => x.id !== item.id));
      notifications.show({ color: 'gray', title: 'Passkey removed', message: `Deleted "${item.label}".` });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete passkey');
    }
  };

  const webauthnOK = passkeySupported();

  return (
    <Modal opened={opened} onClose={onClose} title="Passkeys" size="md">
      <Stack gap="md">
        <Text size="xs" c="dimmed">
          Passkeys let you sign in with your device biometric or hardware security key instead of typing your password.
        </Text>

        {!webauthnOK && (
          <Alert color="yellow" variant="light" py="xs">
            Passkeys require HTTPS (or localhost). Open Aegis Console over HTTPS to register a passkey on this browser.
          </Alert>
        )}

        {error && (
          <Alert color="red" variant="light" py="xs">
            {error}
          </Alert>
        )}

        <form onSubmit={handleRegister}>
          <Stack gap="xs">
            <TextInput
              label="New passkey name"
              placeholder="e.g. Work laptop or YubiKey"
              value={label}
              onChange={(e) => setLabel(e.currentTarget.value)}
              maxLength={64}
              disabled={busy || !webauthnOK}
            />
            <Group align="flex-end" gap="xs">
              <PasswordInput
                style={{ flex: 1 }}
                label="Your password"
                description="Asked again because a passkey keeps working after you sign out."
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.currentTarget.value)}
                disabled={busy || !webauthnOK}
              />
              <Button type="submit" leftSection={<IconPlus size={14} />} loading={busy} disabled={!webauthnOK || !password}>
                Add passkey
              </Button>
            </Group>
          </Stack>
        </form>

        <Stack gap="xs">
          {loading ? (
            <Text size="xs" c="dimmed">
              Loading passkeys...
            </Text>
          ) : items.length === 0 ? (
            <Text size="xs" c="dimmed">
              No passkeys registered for your account yet.
            </Text>
          ) : (
            items.map((item) => (
              <Paper key={item.id} withBorder p="xs" radius="md">
                <Group justify="space-between" wrap="nowrap">
                  <Group gap="xs" wrap="nowrap">
                    <IconKey size={16} />
                    <div>
                      <Text size="sm" fw={500}>
                        {item.label}
                      </Text>
                      <Text size="xs" c="dimmed">
                        Added {formatAge(item.created_at)}
                        {item.last_used_at ? ` · last used ${formatAge(item.last_used_at)}` : ' · never used'}
                      </Text>
                    </div>
                  </Group>
                  <Tooltip label="Remove passkey" withArrow>
                    <ActionIcon color="red" variant="subtle" onClick={() => void handleDelete(item)} aria-label={`Remove ${item.label}`}>
                      <IconTrash size={15} />
                    </ActionIcon>
                  </Tooltip>
                </Group>
              </Paper>
            ))
          )}
        </Stack>
      </Stack>
    </Modal>
  );
}
