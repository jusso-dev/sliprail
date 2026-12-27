interface AllowedHostsFieldProps {
  id: string;
  value: string;
  onChange: (next: string) => void;
  /** Keyring and Key Vault secrets can be added again by anyone who may add credentials. */
  external?: boolean;
}

export function AllowedHostsField({ id, value, onChange, external }: AllowedHostsFieldProps) {
  return (
    <div>
      <label htmlFor={id} className="field-label">
        Use only for these hosts
      </label>
      <input
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-describedby={`${id}-help`}
        placeholder="db-01.example.com.au, *.prod.example.com.au"
        className="field w-full font-mono text-xs"
      />
      <p id={`${id}-help`} className="mt-1 text-xs text-slate-500">
        {external
          ? 'Sliprail will not send it anywhere else. Leave blank for any host.'
          : 'Sliprail will not send it anywhere else, even if someone changes a target. Changing this list later needs the secret again. Leave blank for any host.'}
      </p>
    </div>
  );
}
