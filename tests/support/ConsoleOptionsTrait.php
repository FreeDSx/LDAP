<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use BackedEnum;
use Symfony\Component\Console\Input\InputInterface;

trait ConsoleOptionsTrait
{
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
