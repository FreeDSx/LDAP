<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;

/**
 * The substring index and SQLite memory settings a load test varies between runs, applied as the storage is built.
 */
final class PdoTuningOptionGroup implements OptionGroupInterface
{
    use ConsoleOptionsTrait;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'substring-index',
                null,
                InputOption::VALUE_REQUIRED,
                'Substring index for sqlite or mysql storage: auto, trigram or none',
                'auto',
            )
            ->addOption(
                'sqlite-heap-limit',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of native memory SQLite may hold in each server process; no limit when omitted',
                '',
            )
            ->addOption(
                'sqlite-temp-store',
                null,
                InputOption::VALUE_REQUIRED,
                'Where SQLite keeps temporary tables and indices: default, or file to opt out of memory',
                'default',
            );
    }

    /**
     * @throws InvalidOptionException when an option holds a value the storage cannot take.
     */
    public function tune(
        InputInterface $input,
        PdoConfig $config,
    ): void {
        $config->setSubstringIndexMode($this->substringIndexMode($input));
        $this->applySqliteHeapLimit(
            $input,
            $config,
        );
        $this->applySqliteTempStore(
            $input,
            $config,
        );
    }

    private function substringIndexMode(InputInterface $input): SubstringIndexMode
    {
        $mode = $this->getStringOption(
            $input,
            'substring-index',
        );

        return match ($mode) {
            'auto' => SubstringIndexMode::Auto,
            'trigram' => SubstringIndexMode::Trigram,
            'none' => SubstringIndexMode::None,
            default => throw new InvalidOptionException(
                "Invalid --substring-index value: {$mode}. Expected one of: auto, trigram, none.",
            ),
        };
    }

    private function applySqliteHeapLimit(
        InputInterface $input,
        PdoConfig $config,
    ): void {
        $heapLimit = $this->getStringOption(
            $input,
            'sqlite-heap-limit',
        );
        if ($heapLimit === '') {
            return;
        }

        $bytes = (int) $heapLimit;

        if ($bytes < 1 || $config->getDriver() !== PdoDriver::Sqlite) {
            throw new InvalidOptionException(
                "Invalid --sqlite-heap-limit value: {$heapLimit}. Expected a positive byte count with sqlite storage.",
            );
        }
        $config->setSqliteHeapLimit($bytes);
    }

    private function applySqliteTempStore(
        InputInterface $input,
        PdoConfig $config,
    ): void {
        $tempStore = $this->getStringOption(
            $input,
            'sqlite-temp-store',
        );
        if ($tempStore === 'default') {
            return;
        }
        if ($tempStore !== 'file' || $config->getDriver() !== PdoDriver::Sqlite) {
            throw new InvalidOptionException(
                "Invalid --sqlite-temp-store value: {$tempStore}. Expected default, or file with sqlite storage.",
            );
        }

        // The last pragma wins and overrides the default that keeps temporary storage in memory.
        $config->setSessionStatements([
            ...$config->getSessionStatements(),
            'PRAGMA temp_store = FILE',
        ]);
    }
}
