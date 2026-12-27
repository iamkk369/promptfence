import PageHeader from '../components/layout/PageHeader'
import SectionPlaceholder from '../components/ui/SectionPlaceholder'

export default function SecurityLabPage() {
  return (
    <>
      <PageHeader
        title="Security Lab"
        description="Run security scenarios and inspect test results."
      />
      <SectionPlaceholder
        icon="flask"
        message="M7 Security Lab integration will be implemented later."
        detail="This page is a structural placeholder. No scenarios or results are rendered yet."
      />
    </>
  )
}
