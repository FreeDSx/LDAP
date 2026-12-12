<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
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

    public const MANAGER_PASSWORD = 'manager-pass';

    /**
     * The entry the EXTERNAL client certificate's subject "/DC=bar/DC=foo/CN=extuser" maps to.
     */
    public const EXTERNAL_USER_DN = 'cn=extuser,dc=foo,dc=bar';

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
                'allow-ppolicy-forward',
                null,
                InputOption::VALUE_NONE,
                'Enable password policy with lockout and grant cn=user the privileged ppolicy-state forward extended op',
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
     * The manager password, salted and hashed as a manager password has to be.
     */
    public static function managerPassword(): string
    {
        return self::ssha(self::MANAGER_PASSWORD);
    }

    /**
     * The password under the {SSHA} scheme with a fixed salt, which keeps a test's hash the same run to run.
     */
    public static function ssha(string $password): string
    {
        return '{SSHA}' . base64_encode(sha1(
            $password . 'salt',
            true,
        ) . 'salt');
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options
            ->setAllowAnonymous($input->getOption('allow-anonymous') === true)
            ->setRequireConfidentiality($this->confidentiality($input));

        if (self::usesSasl($input)) {
            $this->applySasl($options);
        }
        if (self::usesExternal($input)) {
            $this->applyExternal(
                $input,
                $options,
            );
        }
        if ($input->getOption('allow-anonymous-writes') === true) {
            $this->applyAnonymousWrites($options);
        }
        if ($input->getOption('allow-ppolicy-forward') === true) {
            $this->applyPasswordPolicyForward($options);
        }
        if ($input->getOption('manager') === true) {
            $options->setManagerPassword(self::managerPassword());
        }
        if ($input->getOption('allow-proxy-to-manager') === true) {
            $options->setAclRules($options->getAclRules()->appendControlRules(ControlRule::allow(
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
            ->withFullAccess(
                Subject::replicaNodes(),
                $content,
            )
            ->appendControlRules(ControlRule::allow(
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

    private function applySasl(ServerOptions $options): void
    {
        $options->setSaslMechanisms(
            ServerOptions::SASL_PLAIN,
            ServerOptions::SASL_CRAM_MD5,
            ServerOptions::SASL_SCRAM_SHA_256,
        );
    }

    private function applyAnonymousWrites(ServerOptions $options): void
    {
        $options
            ->setRequireAuthentication(false)
            ->setAclRules($options->getAclRules()->withFullAccess(
                Subject::anonymous(),
                Target::subtree('dc=foo,dc=bar'),
            ));
    }

    private function applyExternal(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options->getNetworkConfig()
            ->setSslValidateCert(true)
            ->setSslCaCert(self::EXTERNAL_CA_CERT);
        $options->setSaslMechanisms(ServerOptions::SASL_EXTERNAL);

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
            $options->getAclRules()->appendControlRules(ControlRule::allow(
                Subject::dn(self::EXTERNAL_USER_DN),
                Target::subtree('dc=foo,dc=bar'),
                Control::OID_PROXY_AUTHORIZATION,
            )),
        );
    }

    private function applyPasswordPolicyForward(ServerOptions $options): void
    {
        $options->getPasswordConfig()
            ->setPolicy(PasswordOptionGroup::lockoutPolicy());
        $options->setAclRules(
            $options->getAclRules()
                ->appendExtendedOperationRules(
                    ExtendedOperationRule::allow(
                        Subject::dn(SyncOptionGroup::SYNC_IDENTITY),
                        ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
                    ),
                )
                // Matches the base the replica syncs, so the forward reaches exactly what it replicates.
                ->prependAttributeRules(
                    AttributeRule::allow(
                        Subject::dn(SyncOptionGroup::SYNC_IDENTITY),
                        Target::subtree('dc=foo,dc=bar'),
                        PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                        PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                        PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                    )->forWrite(),
                ),
        );
    }
}
