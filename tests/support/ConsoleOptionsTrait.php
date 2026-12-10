<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use BackedEnum;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

trait ConsoleOptionsTrait
{
    /**
     * Reports an option value a group refused as the command's error.
     */
    private function failOnInvalidOption(
        InvalidOptionException $exception,
        InputInterface $input,
        OutputInterface $output,
    ): int {
        (new SymfonyStyle(
            $input,
            $output,
        ))->error($exception->getMessage());

        return Command::FAILURE;
    }

    private function getStringOption(InputInterface $input, string $name): string
    {
        $value = $input->getOption($name);

        return is_string($value) ? $value : '';
    }

    private function getIntOption(
        InputInterface $input,
        string $name,
    ): int {
        return (int) $this->getStringOption(
            $input,
            $name,
        );
    }

    /**
     * A numeric option read as a count, where anything below zero reads as zero.
     *
     * @return non-negative-int
     */
    private function getCountOption(
        InputInterface $input,
        string $name,
    ): int {
        return max(
            0,
            (int) $this->getStringOption(
                $input,
                $name,
            ),
        );
    }

    /**
     * Passes a numeric option to the setter only when it was given, leaving the library default otherwise.
     *
     * @param callable(int): mixed $setter
     */
    private function applyIntWhenGiven(
        InputInterface $input,
        string $name,
        callable $setter,
    ): void {
        $value = $this->getStringOption(
            $input,
            $name,
        );
        if ($value === '') {
            return;
        }

        $setter((int) $value);
    }

    /**
     * @throws InvalidOptionException when the option names a file that cannot be read.
     */
    private function assertReadableWhenGiven(
        InputInterface $input,
        string $name,
    ): void {
        $path = $this->getStringOption(
            $input,
            $name,
        );
        if ($path === '' || (is_file($path) && is_readable($path))) {
            return;
        }

        throw new InvalidOptionException("Invalid --{$name} value: {$path}. Expected a readable file.");
    }

    /**
     * The values an enum-backed option accepts, as its help text and errors list them.
     *
     * @param list<BackedEnum> $cases
     */
    private static function enumChoices(array $cases): string
    {
        return implode(
            ' | ',
            array_map(
                static fn(BackedEnum $case): string => (string) $case->value,
                $cases,
            ),
        );
    }
}
