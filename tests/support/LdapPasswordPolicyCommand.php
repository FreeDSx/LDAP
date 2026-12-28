<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Support\FreeDSx\Ldap\Logging\StdoutLogger;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class LdapPasswordPolicyCommand extends Command
{
    use ConsoleOptionsTrait;

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const FROZEN_DN = 'cn=history-user,dc=foo,dc=bar';

    private const RESET_PROXY_DN = 'cn=reset-proxy,dc=foo,dc=bar';

    private const RESET_USER_DN = 'cn=reset-user,dc=foo,dc=bar';

    private const WRITER_DN = 'cn=writer,dc=foo,dc=bar';

    private const HELPDESK_DN = 'cn=helpdesk,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const SSL_KEY = __DIR__ . '/../resources/cert/test-cases/server.key';

    private const SSL_CERT = __DIR__ . '/../resources/cert/test-cases/server.crt';

    private const POLICY_SEED_LDIF = __DIR__ . '/../resources/seed/password-policy-seed.ldif';

    private const SUBENTRY_SEED_LDIF = __DIR__ . '/../resources/seed/subentry-policy-seed.ldif';

    protected function configure(): void
    {
        $this
            ->setName('ldap-password-policy')
            ->setDescription('Run the test LDAP server with server-side password policy enabled')
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'Transport type (tcp, unix)',
                'tcp',
            )
            ->addOption(
                'port',
                null,
                InputOption::VALUE_REQUIRED,
                'Port to listen on',
                (string) TestWorker::port(),
            )
            ->addOption(
                'subentry-policy',
                null,
                InputOption::VALUE_NONE,
                'Seed a pwdPolicy subentry under an administrative point instead of configuring a policy in PHP',
            )
            ->addOption(
                'report-account-lock',
                null,
                InputOption::VALUE_NONE,
                'Report a locked account in the password policy response control',
            )
            ->addOption(
                'min-delay',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds a failed bind waits under the in-PHP policy, doubling up to twice that (0 = no delay)',
                '0',
            )
            ->addOption(
                'max-failure',
                null,
                InputOption::VALUE_REQUIRED,
                'Failed binds that lock an account under the in-PHP policy (0 = no lockout)',
                '0',
            )
            ->addOption(
                'safe-modify',
                null,
                InputOption::VALUE_NONE,
                'Require a self change under the in-PHP policy to supply the existing password (pwdSafeModify)',
            )
            ->addOption(
                'manager',
                null,
                InputOption::VALUE_NONE,
                'Seed the cn=manager,cn=config password for tests that change the settings stored in cn=config',
            )
            ->addOption(
                'log',
                null,
                InputOption::VALUE_NONE,
                'Write server log messages to stdout for a test to wait on instead of sleeping',
            )
            ->addOption(
                'password-rules',
                null,
                InputOption::VALUE_NONE,
                'Let cn=helpdesk change passwords, and stop some accounts from having theirs changed',
            )
            ->addOption(
                'sqlite-busy-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Milliseconds a write waits on a held SQLite lock before it retries; the driver default when omitted',
                '',
            );
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $transport = $this->getStringOption($input, 'transport');
        $port = (int) $this->getStringOption($input, 'port');
        $useSubentries = $input->getOption('subentry-policy') === true;
        $minDelay = max(
            0,
            (int) $this->getStringOption(
                $input,
                'min-delay',
            ),
        );
        $maxFailure = max(
            0,
            (int) $this->getStringOption(
                $input,
                'max-failure',
            ),
        );

        $network = (new NetworkConfig())
            ->setPort($port)
            ->setTransport($transport)
            // StartTLS has to be reachable, since the reset gate is required to permit it.
            ->setSslCert(self::SSL_CERT)
            ->setSslCertKey(self::SSL_KEY)
            ->setSocketAcceptTimeout(0.1);

        $dbPath = TestWorker::path('password_policy.sqlite');

        foreach ([$dbPath, $dbPath . '-wal', $dbPath . '-shm'] as $path) {
            if (file_exists($path)) {
                unlink($path);
            }
        }

        $options = (new ServerOptions(
            new DatabaseConfig(
                $this->sqliteConfig(
                    $input,
                    $dbPath,
                ),
                ['dc=foo,dc=bar'],
            ),
            networkConfig: $network,
            initialSettings: TestServerOptions::withoutPolicy()
                ->setAccess(new AccessSettings(
                    [self::ADMIN_DN],
                    rules: self::standingRules(),
                )),
        ))
            ->setLogger($input->getOption('log') === true ? new StdoutLogger() : null)
            ->setOnServerReady(fn() => fwrite(STDOUT, 'server starting...' . PHP_EOL));

        if ($input->getOption('manager') === true) {
            $options->getInitialSettings()
                ->setManagerPassword(AuthOptionGroup::managerPassword());
        }

        $options->getInitialSettings()
            ->setAuth(new AuthSettings(saslMechanisms: AuthOptionGroup::SASL_MECHANISMS))
            ->setPasswords(new PasswordSettings(
                reportAccountLock: $input->getOption('report-account-lock') === true,
            ));
        $options->getPasswordConfig()->setStorage(TestServerOptions::cheapHashing());

        if ($input->getOption('password-rules') === true) {
            TestServerOptions::addRules(
                $options,
                ...self::passwordRules(),
            );
        }

        // The subentry run has no default, so any enforcement observed can only come from the subentry.
        if (!$useSubentries) {
            $options->getInitialSettings()
                // pwdMustChange is what makes the seeded pwdReset binding, per draft-behera-11 7.2.
                ->setPasswordPolicy(new PasswordPolicy(
                    change: new PasswordChangeRules(
                        mustChange: true,
                        safeModify: $input->getOption('safe-modify') === true ? true : null,
                    ),
                    lockout: new PasswordLockoutRules(
                        enabled: $maxFailure > 0,
                        maxFailure: $maxFailure,
                        minDelay: $minDelay,
                        maxDelay: $minDelay * 2,
                    ),
                ));
        }

        $server = new LdapServer($options);
        $server->seed(new FileLdifLoader(
            $useSubentries
                ? self::SUBENTRY_SEED_LDIF
                : self::POLICY_SEED_LDIF,
        ));
        $server->run();

        return Command::SUCCESS;
    }

    /**
     * @return list<AccessRule>
     */
    private static function standingRules(): array
    {
        return [
            AccessRule::allow(
                'acting as anyone',
                100,
                [AccessRight::Control],
            )
                ->to(AccessSubject::user(self::RESET_PROXY_DN))
                ->on(AccessTarget::everyEntry())
                ->forOids(Control::OID_PROXY_AUTHORIZATION),
            AccessRule::preset(
                'managing every entry',
                100,
                [AccessPreset::ManageEntries],
            )
                ->to(AccessSubject::user(self::WRITER_DN))
                ->on(AccessTarget::everyEntry()),
            // The policy tests use a self write of a personal attribute as an ordinary, non-password write.
            AccessRule::allow(
                'own personal details',
                100,
                [AccessRight::Modify],
            )
                ->to(AccessSubject::self())
                ->on(AccessTarget::everyEntry())
                ->forAttributes(
                    'description',
                    'displayName',
                ),
            AccessRule::preset(
                'unlocking the user',
                100,
                [AccessPreset::AccountStatus],
            )
                ->to(AccessSubject::user(self::HELPDESK_DN))
                ->on(AccessTarget::entry(self::USER_DN)),
        ];
    }

    /**
     * @return list<AccessRule>
     */
    private static function passwordRules(): array
    {
        return [
            AccessRule::deny(
                'frozen password',
                10,
                [AccessRight::Modify],
            )
                ->to(AccessSubject::anyone())
                ->on(AccessTarget::entry(self::FROZEN_DN))
                ->forAttributes('userPassword'),
            AccessRule::preset(
                'resetting passwords',
                20,
                [AccessPreset::PasswordReset],
            )
                ->to(AccessSubject::user(self::HELPDESK_DN))
                ->on(AccessTarget::everyEntry()),
            // Of the two accounts that must change their password, only the first may.
            AccessRule::allow(
                'own password',
                20,
                [AccessRight::Modify],
            )
                ->to(AccessSubject::self())
                ->on(AccessTarget::entry(self::RESET_PROXY_DN))
                ->forAttributes('userPassword'),
            AccessRule::deny(
                'no changes',
                30,
                [AccessRight::Modify],
            )
                ->to(
                    AccessSubject::user(self::RESET_PROXY_DN),
                    AccessSubject::user(self::RESET_USER_DN),
                )
                ->on(AccessTarget::everyEntry())
                ->forAttributes('*'),
        ];
    }

    private function sqliteConfig(
        InputInterface $input,
        string $dbPath,
    ): PdoConfig {
        $config = PdoConfig::forSqlite($dbPath);
        $busyTimeout = $this->getStringOption(
            $input,
            'sqlite-busy-timeout',
        );

        if ($busyTimeout === '') {
            return $config;
        }

        return $config->setSqliteBusyTimeout(max(
            0,
            (int) $busyTimeout,
        ));
    }
}
