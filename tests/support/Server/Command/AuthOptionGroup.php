<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\SingleCertificateMapper;

use function is_string;

/**
 * Who may bind and how, and the access rules the test identities are granted.
 */
final class AuthOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public const MANAGER_DN = ConfigDn::Manager->value;

    public const MANAGER_PASSWORD = 'test-manager-pass';

    /**
     * The entry the EXTERNAL client certificate's subject "/DC=bar/DC=foo/CN=extuser" maps to.
     */
    public const EXTERNAL_USER_DN = 'cn=extuser,dc=foo,dc=bar';

    /**
     * What a server started with the "sasl" option allows.
     */
    public const SASL_MECHANISMS = [
        SaslMechanism::External,
        SaslMechanism::Plain,
        SaslMechanism::CramMd5,
        SaslMechanism::ScramSha256,
    ];

    /**
     * The manager password hashed with argon2id at the minimum cost, fixed so a test's hash is the same run to run.
     */
    private const MANAGER_PASSWORD_HASH = '{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$SnBXVkNMVW1QblJNbDBmZA'
        . '$vfjCENdTeG1phHGcXorDOR6nWmTcQ8Glptu0nQBbW9M';

    private const EXTERNAL_CA_CERT = __DIR__ . '/../../../resources/cert/test-cases/ext-ca.crt';

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'allow-anonymous',
                null,
                InputOption::VALUE_NONE,
                'Allow anonymous bind',
            )
            ->addOption(
                'allow-anonymous-writes',
                null,
                InputOption::VALUE_NONE,
                'Let an anonymous session write below dc=foo,dc=bar',
            )
            ->addOption(
                'require-confidentiality',
                null,
                InputOption::VALUE_REQUIRED,
                'Refuse unprotected connections: none, bind (credential-bearing binds), or all (every operation)',
                'none',
            )
            ->addOption(
                'sasl',
                null,
                InputOption::VALUE_NONE,
                'Enable SASL mechanisms with plaintext-password storage',
            )
            ->addOption(
                'external',
                null,
                InputOption::VALUE_NONE,
                'Enable SASL EXTERNAL with client-certificate validation (implies TLS)',
            )
            ->addOption(
                'external-allow-proxy',
                null,
                InputOption::VALUE_NONE,
                'Grant the EXTERNAL cert identity (cn=extuser) the Proxied Authorization control over dc=foo,dc=bar',
            )
            ->addOption(
                'lockout-policy',
                null,
                InputOption::VALUE_NONE,
                'Enable a default password policy that locks an account after repeated bind failures',
            )
            ->addOption(
                'manager',
                null,
                InputOption::VALUE_NONE,
                'Seed the cn=manager,cn=config password so tests can bind as the manager',
            )
            ->addOption(
                'external-identity',
                null,
                InputOption::VALUE_REQUIRED,
                'The DN to map the EXTERNAL client certificate (CN=extuser) to, such as a certificate-only manager',
            )
            ->addOption(
                'allow-proxy-to-manager',
                null,
                InputOption::VALUE_NONE,
                'Grant cn=user the Proxied Authorization control over the manager entry',
            )
            ->addOption(
                'grant-nodes',
                null,
                InputOption::VALUE_NONE,
                'Grant registered read-only nodes full access and Proxied Authorization below dc=foo,dc=bar',
            );
    }

    public static function usesSasl(InputInterface $input): bool
    {
        return $input->getOption('sasl') === true;
    }

    public static function usesExternal(InputInterface $input): bool
    {
        return $input->getOption('external') === true;
    }

    /**
     * The manager password, hashed as a manager password has to be.
     */
    public static function managerPassword(): string
    {
        return self::MANAGER_PASSWORD_HASH;
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options->getInitialSettings()->setAuth(new AuthSettings(
            requireAuthentication: $input->getOption('allow-anonymous-writes') !== true,
            allowAnonymous: $input->getOption('allow-anonymous') === true,
            requireConfidentiality: $this->confidentiality($input),
            saslMechanisms: self::usesSasl($input)
                ? self::SASL_MECHANISMS
                : AuthSettings::DEFAULT_SASL_MECHANISMS,
        ));

        if (self::usesExternal($input)) {
            $this->applyExternal(
                $input,
                $options,
            );
        }
        if ($input->getOption('allow-anonymous-writes') === true) {
            $this->applyAnonymousWrites($options);
        }
        if ($input->getOption('lockout-policy') === true) {
            $options->getInitialSettings()
                ->setPasswordPolicy(PasswordOptionGroup::lockoutPolicy());
        }
        if ($input->getOption('manager') === true) {
            $options->getInitialSettings()
                ->setManagerPassword(self::managerPassword());
        }
        if ($input->getOption('allow-proxy-to-manager') === true) {
            $options->setAclRules($options->getAclRules()->append(ControlRule::allow(
                Subject::dn('cn=user,dc=foo,dc=bar'),
                Target::dn(self::MANAGER_DN),
                Control::OID_PROXY_AUTHORIZATION,
            )));
        }
        if ($input->getOption('grant-nodes') === true) {
            $this->applyNodeGrants($options);
        }
    }

    private function applyNodeGrants(ServerOptions $options): void
    {
        $content = Target::subtree('dc=foo,dc=bar');

        $options->setAclRules($options->getAclRules()
            ->with(RulePresets::fullAccess(
                Subject::replicaNodes(),
                $content,
            ))
            ->append(ControlRule::allow(
                Subject::replicaNodes(),
                $content,
                Control::OID_PROXY_AUTHORIZATION,
            )));
    }

    private function confidentiality(InputInterface $input): ConfidentialityRequirement
    {
        $confidentiality = $this->getStringOption(
            $input,
            'require-confidentiality',
        );

        return match ($confidentiality) {
            'bind' => ConfidentialityRequirement::CredentialBind,
            'all' => ConfidentialityRequirement::AllOperations,
            default => ConfidentialityRequirement::None,
        };
    }

    private function applyAnonymousWrites(ServerOptions $options): void
    {
        $options->setAclRules($options->getAclRules()->with(RulePresets::fullAccess(
            Subject::anonymous(),
            Target::subtree('dc=foo,dc=bar'),
        )));
    }

    private function applyExternal(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options->getNetworkConfig()
            ->setSslValidateCert(true)
            ->setSslCaCert(self::EXTERNAL_CA_CERT);

        $identity = $input->getOption('external-identity');
        if (is_string($identity)) {
            $options->setExternalCredentialMapper(new SingleCertificateMapper(
                'extuser',
                $identity,
            ));
        }
        if ($input->getOption('external-allow-proxy') !== true) {
            return;
        }

        $options->setAclRules(
            $options->getAclRules()->append(ControlRule::allow(
                Subject::dn(self::EXTERNAL_USER_DN),
                Target::subtree('dc=foo,dc=bar'),
                Control::OID_PROXY_AUTHORIZATION,
            )),
        );
    }
}
