<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;

/**
 * How strictly writes are held to the schema, what is added to it and how much an attribute or entry may hold.
 */
final class SchemaOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public function define(Command $command): void
    {
        $limits = new EntryLimitSettings();
        $command
            ->addOption(
                'validation-mode',
                null,
                InputOption::VALUE_REQUIRED,
                'Schema validation mode (strict, lenient, off)',
                'strict',
            )
            ->addOption(
                'schema-ldif',
                null,
                InputOption::VALUE_REQUIRED,
                'Path to a subschema LDIF file stored as a schema set on the first start',
                '',
            )
            ->addOption(
                'max-attribute-values',
                null,
                InputOption::VALUE_REQUIRED,
                'How many values an attribute may hold when its type declares no cap of its own',
                (string) $limits->getMaxAttributeValues(),
            )
            ->addOption(
                'max-value-bytes',
                null,
                InputOption::VALUE_REQUIRED,
                'How many bytes a value may take when its type declares no cap of its own',
                (string) $limits->getMaxValueBytes(),
            )
            ->addOption(
                'max-entry-bytes',
                null,
                InputOption::VALUE_REQUIRED,
                'How many bytes an entry may hold, linked values aside',
                (string) $limits->getMaxEntryBytes(),
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options->getInitialSettings()->setEntryLimits(new EntryLimitSettings(
            maxAttributeValues: $this->getCountOption(
                $input,
                'max-attribute-values',
            ),
            maxValueBytes: $this->getCountOption(
                $input,
                'max-value-bytes',
            ),
            maxEntryBytes: $this->getCountOption(
                $input,
                'max-entry-bytes',
            ),
        ));
        $options->getSchemaConfig()->setValidationMode($this->validationMode($input));

        $this->assertReadableWhenGiven(
            $input,
            'schema-ldif',
        );
        $schemaLdif = $this->getStringOption(
            $input,
            'schema-ldif',
        );
        if ($schemaLdif === '') {
            return;
        }

        $options->getInitialSettings()->addSchema(
            'test',
            new LdifSchemaSource($schemaLdif),
        );
    }

    private function validationMode(InputInterface $input): SchemaValidationMode
    {
        $mode = $this->getStringOption(
            $input,
            'validation-mode',
        );

        return match ($mode) {
            'strict' => SchemaValidationMode::Strict,
            'lenient' => SchemaValidationMode::Lenient,
            'off' => SchemaValidationMode::Off,
            default => throw new InvalidOptionException(
                "Invalid --validation-mode value: {$mode}. Expected one of: strict, lenient, off.",
            ),
        };
    }
}
