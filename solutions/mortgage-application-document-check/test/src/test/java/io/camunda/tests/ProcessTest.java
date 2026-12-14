package io.camunda.tests;

import io.camunda.process.test.api.CamundaSpringProcessTest;
import io.camunda.process.test.api.TestDeployment;
import io.camunda.process.test.api.testCases.TestCase;
import io.camunda.process.test.api.testCases.TestCaseRunner;
import io.camunda.process.test.api.testCases.TestCaseSource;
import org.junit.jupiter.params.ParameterizedTest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
@CamundaSpringProcessTest
@TestDeployment(
    resources = {
      "MortgageApplicationDocumentCheckProcess.bpmn",
      "check-documents-complete.dmn",
      "find-application-issues.dmn",
      "mortgage-application-start.form",
      "confirm-document-type.form",
      "request-missing-documents.form",
      "review-application.form"
    })
public class ProcessTest {

  @Autowired private TestCaseRunner testCaseRunner;

  @ParameterizedTest
  @TestCaseSource(directory = "/scenarios")
  void shouldPass(final TestCase testCase, final String fileName) {
    testCaseRunner.run(testCase);
  }
}
