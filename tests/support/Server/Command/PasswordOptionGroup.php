<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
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
     * The lockout policy a provider forwards bind state under, which a replica mirrors.
     */
    public static function lockoutPolicy(): PasswordPolicy
    {
        return new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            ),
        );
    }

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'max-password-values',
                null,
                InputOption::VALUE_REQUIRED,
                'How many userPassword values the password configuration lets an entry hold',
                (string) PasswordConfig::DEFAULT_MAX_PASSWORD_VALUES,
            )
            ->addOption(
                'hash-scheme',
                null,
                InputOption::VALUE_REQUIRED,
                'The scheme new passwords are hashed with instead of the default: argon2, bcrypt or ssha',
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $password = $options->getPasswordConfig()
            ->setMaxPasswordValues(max(
                1,
                $this->getIntOption(
                    $input,
                    'max-password-values',
                ),
            ));

        $scheme = $this->getStringOption(
            $input,
            'hash-scheme',
        );
        if ($scheme === '') {
            return;
        }

        $password->setStorage($this->storage($scheme));
    }

    private function storage(string $scheme): PasswordStorage
    {
        return match ($scheme) {
            'argon2' => PasswordStorage::argon2id(),
            'bcrypt' => PasswordStorage::bcrypt(),
            'ssha' => PasswordStorage::ssha(),
            default => throw new InvalidOptionException(
                "Invalid --hash-scheme value: {$scheme}. Expected one of: argon2, bcrypt, ssha.",
            ),
        };
    }
}
