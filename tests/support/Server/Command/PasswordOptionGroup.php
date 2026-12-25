<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;

/**
 * How many passwords an entry may hold, the scheme new ones are hashed with and the lockout policy tests enable.
 */
final class PasswordOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    /**
     * Low enough that a test locks an account within a few binds.
     */
    private const TEST_MAX_FAILURE = 2;

    /**
     * A threshold of zero never trips the lockout, while every failure is still recorded.
     */
    private const RECORDING_MAX_FAILURE = 0;

    /**
     * The lockout policy a provider merges forwarded bind state under, which a replica takes from it.
     *
     * @param non-negative-int $maxFailure
     */
    public static function lockoutPolicy(int $maxFailure = self::TEST_MAX_FAILURE): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: $maxFailure,
            ),
        );
    }

    public function define(Command $command): void
    {
        $defaults = new PasswordSettings();

        $command
            ->addOption(
                'max-password-values',
                null,
                InputOption::VALUE_REQUIRED,
                'How many userPassword values the password settings let an entry hold',
                (string) $defaults->getMaxPasswordValues(),
            )
            ->addOption(
                'hash-scheme',
                null,
                InputOption::VALUE_REQUIRED,
                sprintf(
                    'The scheme new passwords are hashed with instead of the default (%s)',
                    self::enumChoices(PasswordHash::cases()),
                ),
            )
            ->addOption(
                'password-policy',
                null,
                InputOption::VALUE_REQUIRED,
                sprintf(
                    'Default password policy (%s): lockout records every bind\'s outcome without ever locking an account',
                    self::enumChoices(PasswordPolicyMode::cases()),
                ),
                PasswordPolicyMode::None->value,
            )
            ->addOption(
                'last-success-precision',
                null,
                InputOption::VALUE_REQUIRED,
                'How many seconds a stored pwdLastSuccess may trail a successful bind before the bind writes it again',
                (string) $defaults->getLastSuccessPrecision(),
            )
            ->addOption(
                'min-bcrypt-cost',
                null,
                InputOption::VALUE_REQUIRED,
                'The least cost a bcrypt hash of the manager or a node may name, instead of the default',
            )
            ->addOption(
                'report-account-lock',
                null,
                InputOption::VALUE_NONE,
                'Report a locked account in the password policy response control',
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $password = $options->getPasswordConfig();
        $options->getInitialSettings()->setPasswords(new PasswordSettings(
            reportAccountLock: $input->getOption('report-account-lock') === true,
            maxPasswordValues: max(
                1,
                $this->getIntOption(
                    $input,
                    'max-password-values',
                ),
            ),
            lastSuccessPrecision: $this->getCountOption(
                $input,
                'last-success-precision',
            ),
        ));
        $this->applyPolicy(
            $input,
            $options->getInitialSettings(),
        );
        $this->applyMinBcryptCost(
            $input,
            $password,
        );

        $scheme = $this->getStringOption(
            $input,
            'hash-scheme',
        );
        if ($scheme === '') {
            return;
        }

        $password->setStorage($this->hash($scheme)->storage());
    }

    /**
     * Leaves the policy alone unless one is named, since another group may already have set it.
     *
     * @throws InvalidOptionException when the policy is not one the group knows.
     */
    private function applyPolicy(
        InputInterface $input,
        InitialSettings $initial,
    ): void {
        $value = $this->getStringOption(
            $input,
            'password-policy',
        );
        $policy = PasswordPolicyMode::tryFrom($value) ?? throw new InvalidOptionException(sprintf(
            'Invalid --password-policy value: %s. Expected one of: %s.',
            $value,
            self::enumChoices(PasswordPolicyMode::cases()),
        ));
        if ($policy === PasswordPolicyMode::None) {
            return;
        }

        $initial->setPasswordPolicy(match ($policy) {
            PasswordPolicyMode::Lockout => self::lockoutPolicy(self::RECORDING_MAX_FAILURE),
            PasswordPolicyMode::Standard => PasswordPolicy::standard(),
        });
    }

    private function applyMinBcryptCost(
        InputInterface $input,
        PasswordConfig $password,
    ): void {
        if ($this->getStringOption($input, 'min-bcrypt-cost') === '') {
            return;
        }

        $password->getHashLimits()->setMinBcryptCost(max(
            1,
            $this->getIntOption(
                $input,
                'min-bcrypt-cost',
            ),
        ));
    }

    /**
     * @throws InvalidOptionException when the scheme is not one the group knows.
     */
    private function hash(string $scheme): PasswordHash
    {
        return PasswordHash::tryFrom($scheme) ?? throw new InvalidOptionException(sprintf(
            'Invalid --hash-scheme value: %s. Expected one of: %s.',
            $scheme,
            self::enumChoices(PasswordHash::cases()),
        ));
    }
}
